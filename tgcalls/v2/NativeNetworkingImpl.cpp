#include "v2/NativeNetworkingImpl.h"
#include <cerrno>
#include <deque>
#include "rtc_base/byte_buffer.h"
#include "rtc_base/socket_adapters.h"
#include "rtc_base/socket_factory.h"
#include "p2p/base/p2p_constants.h"
#include "api/environment/environment_factory.h"
#include "rtc_base/time_utils.h"
#include "rtc_base/crypto_random.h"
#include "p2p/dtls/dtls_transport.h"
#include "pc/ice_transport.h"
#include "v2/MtProtoDtlsTransport.h"

#include "p2p/base/basic_packet_socket_factory.h"
#include "p2p/client/basic_port_allocator.h"
#include "p2p/base/p2p_transport_channel.h"
#include "p2p/base/basic_async_resolver_factory.h"
#include "api/packet_socket_factory.h"
#include "rtc_base/rtc_certificate_generator.h"
#include "p2p/base/ice_credentials_iterator.h"
#include "api/jsep_ice_candidate.h"
#include "p2p/dtls/dtls_transport_factory.h"
#include "pc/dtls_srtp_transport.h"
#include "pc/dtls_transport.h"
#include "pc/jsep_transport_controller.h"
#include "api/async_dns_resolver.h"

#include "TurnCustomizerImpl.h"
#include "ReflectorRelayPortFactory.h"
#include "SctpDataChannelProviderInterfaceImpl.h"
#include "StaticThreads.h"
#include "platform/PlatformInterface.h"
#include "p2p/base/turn_port.h"

#include "ReflectorPort.h"
#include "FieldTrialsConfig.h"
#include "EncryptedConnection.h"
#include "v2/CustomParameters.h"

namespace tgcalls {

namespace {

using webrtc::BufferedReadAdapter;
using webrtc::ByteBufferReader;
using webrtc::ByteBufferWriter;
using webrtc::Socket;
using webrtc::SocketAddress;

class AsyncSocksProxySocket : public BufferedReadAdapter {
public:
    AsyncSocksProxySocket(Socket* socket,
                          const SocketAddress& proxy,
                          absl::string_view username,
                          const std::string& password,
                          uint8_t command = 1);
    ~AsyncSocksProxySocket() override;

    AsyncSocksProxySocket(const AsyncSocksProxySocket&) = delete;
    AsyncSocksProxySocket& operator=(const AsyncSocksProxySocket&) = delete;

    int Bind(const SocketAddress&) override {
        return BufferedReadAdapter::Bind(SocketAddress(proxy_.ipaddr(), 0));
    }
    int Connect(const SocketAddress& addr) override;
    SocketAddress GetRemoteAddress() const override;
    int Close() override;
    ConnState GetState() const override;

    uint16_t GetBoundPort() const {
        return bound_port_;
    }

protected:
    void OnConnectEvent(Socket* socket) override;
    void ProcessInput(char* data, size_t* len) override;

private:
    void SendHello();
    void SendAuth();
    void SendConnect();
    void Error(int error);

    enum State {
        SS_INIT,
        SS_HELLO,
        SS_AUTH,
        SS_CONNECT,
        SS_TUNNEL,
        SS_ERROR
    };

    State state_;
    SocketAddress proxy_;
    SocketAddress dest_;
    std::string user_;
    std::string pass_;
    uint8_t command_;
    uint16_t bound_port_ = 0;
};

AsyncSocksProxySocket::AsyncSocksProxySocket(
        Socket* socket,
        const SocketAddress& proxy,
        absl::string_view username,
        const std::string& password,
        uint8_t command)
        : BufferedReadAdapter(socket, 1024),
          state_(SS_ERROR),
          proxy_(proxy),
          user_(username),
          pass_(password),
          command_(command) {
}

AsyncSocksProxySocket::~AsyncSocksProxySocket() = default;

int AsyncSocksProxySocket::Connect(const SocketAddress& addr) {
  dest_ = addr;
  state_ = SS_INIT;

  BufferInput(true);

  return BufferedReadAdapter::Connect(proxy_);
}

SocketAddress AsyncSocksProxySocket::GetRemoteAddress() const {
  return dest_;
}

int AsyncSocksProxySocket::Close() {
  state_ = SS_ERROR;
  dest_.Clear();

  return BufferedReadAdapter::Close();
}

Socket::ConnState AsyncSocksProxySocket::GetState() const {
  if (state_ < SS_TUNNEL) {
    return CS_CONNECTING;
  }

  if (state_ == SS_TUNNEL) {
    return CS_CONNECTED;
  }

  return CS_CLOSED;
}

void AsyncSocksProxySocket::OnConnectEvent(Socket* socket) {
  SendHello();
}

void AsyncSocksProxySocket::ProcessInput(char* data, size_t* len) {
  RTC_DCHECK(state_ < SS_TUNNEL);

  ByteBufferReader response(std::span(reinterpret_cast<const uint8_t*>(data), *len));

  if (state_ == SS_HELLO) {
    uint8_t version;
    uint8_t method;

    if (!response.ReadUInt8(&version) ||
        !response.ReadUInt8(&method)) {
      return;
    }

    if (version != 5) {
      Error(0);
      return;
    }

    if (method == 0) {
      SendConnect();
    } else if (method == 2) {
      SendAuth();
    } else {
      Error(SOCKET_EACCES);
      return;
    }

  } else if (state_ == SS_AUTH) {
    uint8_t version;
    uint8_t status;

    if (!response.ReadUInt8(&version) ||
        !response.ReadUInt8(&status)) {
      return;
    }

    if (version != 1 || status != 0) {
      Error(SOCKET_EACCES);
      return;
    }

    SendConnect();

  } else if (state_ == SS_CONNECT) {
    uint8_t version;
    uint8_t reply;
    uint8_t reserved;
    uint8_t address_type;

    if (!response.ReadUInt8(&version) ||
        !response.ReadUInt8(&reply) ||
        !response.ReadUInt8(&reserved) ||
        !response.ReadUInt8(&address_type)) {
      return;
    }

    if (version != 5 || reply != 0) {
      Error(SOCKET_EACCES);
      return;
    }

    uint16_t port;

    if (address_type == 1) {
      uint32_t address;

      if (!response.ReadUInt32(&address) ||
          !response.ReadUInt16(&port)) {
        return;
      }

    } else if (address_type == 3) {
      uint8_t length;
      std::string address;

      if (!response.ReadUInt8(&length) ||
          !response.ReadString(&address, length) ||
          !response.ReadUInt16(&port)) {
        return;
      }

    } else if (address_type == 4) {
      std::string address;

      if (!response.ReadString(&address, 16) ||
          !response.ReadUInt16(&port)) {
        return;
      }

    } else {
      Error(0);
      return;
    }
    bound_port_ = port;
    state_ = SS_TUNNEL;
  }

  // Оставляем в буфере байты, которые идут уже после SOCKS handshake.
  *len = response.Length();

  if (*len > 0) {
    memmove(data, response.Data(), *len);
  }

  if (state_ != SS_TUNNEL) {
    return;
  }

  const bool remainder = *len > 0;

  BufferInput(false);
  NotifyConnectEvent(this);

  if (remainder) {
    NotifyReadEvent(this);
  }
}

void AsyncSocksProxySocket::SendHello() {
  ByteBufferWriter request;

  request.WriteUInt8(5);

  if (user_.empty()) {
    request.WriteUInt8(1);
    request.WriteUInt8(0);
  } else {
    request.WriteUInt8(2);
    request.WriteUInt8(0);
    request.WriteUInt8(2);
  }

  DirectSend(request.Data(), request.Length());
  state_ = SS_HELLO;
}

void AsyncSocksProxySocket::SendAuth() {
  webrtc::ByteBufferWriterT<webrtc::ZeroOnFreeBuffer<uint8_t>> request;

  request.WriteUInt8(1);

  request.WriteUInt8(static_cast<uint8_t>(user_.size()));
  request.WriteString(user_);

  request.WriteUInt8(static_cast<uint8_t>(pass_.size()));
  request.WriteString(pass_);

  DirectSend(request.Data(), request.Length());
  state_ = SS_AUTH;
}

void AsyncSocksProxySocket::SendConnect() {
  ByteBufferWriter request;

  request.WriteUInt8(5);         // VER = SOCKS5
  request.WriteUInt8(command_);  // CMD = CONNECT(1) или UDP ASSOCIATE(3)
  request.WriteUInt8(0);         // RSV

  if (dest_.IsUnresolvedIP()) {
    const std::string hostname = dest_.hostname();

    request.WriteUInt8(3);
    request.WriteUInt8(static_cast<uint8_t>(hostname.size()));
    request.WriteString(hostname);
  } else if (dest_.family() == AF_INET) {
    request.WriteUInt8(1);
    request.WriteUInt32(ntohl(dest_.ipaddr().ipv4_address().s_addr));
  } else if (dest_.family() == AF_INET6) {
    request.WriteUInt8(4);
    const auto ip = dest_.ipaddr().ipv6_address();
    request.Write(std::span(ip.s6_addr));
  } else {
    Error(EAFNOSUPPORT);
    return;
  }

  request.WriteUInt16(dest_.port());

  DirectSend(request.Data(), request.Length());
  state_ = SS_CONNECT;
}

void AsyncSocksProxySocket::Error(int error) {
  state_ = SS_ERROR;

  BufferInput(false);
  Close();

  SetError(error != 0 ? error : SOCKET_EACCES);
  NotifyCloseEvent(this, GetError());
}

class Socks5UdpPacketSocket final : public webrtc::AsyncPacketSocket {
public:
    static Socks5UdpPacketSocket *Create(
            webrtc::SocketFactory *factory,
            const webrtc::SocketAddress &localAddress,
            uint16_t minPort,
            uint16_t maxPort,
            const Proxy &proxy) {

        auto *result = new Socks5UdpPacketSocket(factory, proxy);

        if (!result->initialize(localAddress, minPort, maxPort)) {
            delete result;
            return nullptr;
        }

        return result;
    }

    ~Socks5UdpPacketSocket() override {
        Close();
    }

    webrtc::SocketAddress GetLocalAddress() const override {
        if (_udpSocket) {
            return _logicalAddress;
        }
        return webrtc::SocketAddress();
    }

    webrtc::SocketAddress GetRemoteAddress() const override {
        return webrtc::SocketAddress();
    }

    int Send(
            const void *pv,
            size_t cb,
            const webrtc::AsyncSocketPacketOptions &options) override {
        SetError(EINVAL);
        return -1;
    }

    int SendTo(
            const void *pv,
            size_t cb,
            const webrtc::SocketAddress &addr,
            const webrtc::AsyncSocketPacketOptions &options) override {

        if (!_udpSocket || _closed) {
            SetError(ENOTCONN);
            return -1;
        }
        if (!_ready) {
            if (_pending.size() >= 32) {
                _pending.pop_front();
            }

            PendingPacket packet;
            packet.data.resize(cb);
            memcpy(packet.data.data(), pv, cb);
            packet.address = addr;
            packet.options = options;

            _pending.push_back(std::move(packet));

            // Для вызывающей стороны пакет принят нами в очередь.
            return static_cast<int>(cb);
        }

        return sendNow(pv, cb, addr, options);
    }

    int Close() override {
        _ready = false;
        _closed = true;
        _pending.clear();

        if (_controlSocket) {
            _controlSocket->UnsubscribeConnectEvent(this);
            _controlSocket->UnsubscribeCloseEvent(this);
            _controlSocket->Close();
            _controlSocket.reset();
        }

        if (_udpSocket) {
            int result = _udpSocket->Close();
            _udpSocket.reset();
            return result;
        }

        return 0;
    }

    State GetState() const override {
        return _udpSocket ? STATE_BOUND : STATE_CLOSED;
    }

    int GetOption(webrtc::Socket::Option opt, int *value) override {
        if (!_udpSocket) {
            return -1;
        }

        return _udpSocket->GetOption(opt, value);
    }

    int SetOption(webrtc::Socket::Option opt, int value) override {
        if (!_udpSocket) {
            return -1;
        }

        return _udpSocket->SetOption(opt, value);
    }

    int GetError() const override {
        if (!_udpSocket) {
            return _error;
        }

        return _udpSocket->GetError();
    }

    void SetError(int error) override {
        _error = error;

        if (_udpSocket) {
            _udpSocket->SetError(error);
        }
    }

private:
    struct PendingPacket {
        std::vector<uint8_t> data;
        webrtc::SocketAddress address;
        webrtc::AsyncSocketPacketOptions options;
    };

    Socks5UdpPacketSocket(
            webrtc::SocketFactory *factory,
            const Proxy &proxy)
            : _factory(factory),
              _proxy(proxy) {
    }

    static int bindUdpSocket(
            webrtc::Socket *socket,
            const webrtc::SocketAddress &address,
            uint16_t minPort,
            uint16_t maxPort) {

        if (address.port() != 0 || (minPort == 0 && maxPort == 0)) {
            return socket->Bind(address);
        }

        for (uint16_t port = minPort; port <= maxPort; ++port) {
            webrtc::SocketAddress candidate(address.ipaddr(), port);

            if (socket->Bind(candidate) == 0) {
                return 0;
            }

            if (port == 65535) {
                break;
            }
        }

        return -1;
    }

    bool initialize(
            const webrtc::SocketAddress &localAddress,
            uint16_t minPort,
            uint16_t maxPort) {

        // UDP socket, которым физически общаемся с локальным Mieru relay.
        webrtc::Socket *udp =
                _factory->CreateSocket(localAddress.family(), SOCK_DGRAM);

        if (!udp) {
            RTC_LOG(LS_ERROR) << "QiQi SOCKS5 UDP: can't create UDP socket";
            return false;
        }

        // Keep ICE's interface address, but bind the AWG-facing socket to
        // loopback. The authenticated control request pins its exact port.
        const bool awg = _proxy.login == "qiqigram-awg" && _proxy.host == "127.0.0.1";
        const auto bindAddress = awg
                ? webrtc::SocketAddress(_proxy.host, localAddress.port())
                : localAddress;
        if (bindUdpSocket(udp, bindAddress, minPort, maxPort) < 0) {
            RTC_LOG(LS_ERROR)
            << "QiQi SOCKS5 UDP: UDP bind failed: "
            << udp->GetError();

            delete udp;
            return false;
        }

        _udpSocket.reset(udp);
        _logicalAddress = _udpSocket->GetLocalAddress();
        if (awg) {
            _logicalAddress.SetIP(localAddress.ipaddr());
        }

        _udpSocket->SubscribeReadEvent(this, [this](webrtc::Socket *socket) { onUdpRead(socket); });

        _udpSocket->SubscribeWriteEvent(this, [this](webrtc::Socket *socket) { onUdpWrite(socket); });

        // TCP control connection SOCKS5 UDP ASSOCIATE.
        webrtc::Socket *control =
                _factory->CreateSocket(AF_INET, SOCK_STREAM);

        if (!control) {
            RTC_LOG(LS_ERROR)
            << "QiQi SOCKS5 UDP: can't create control socket";
            return false;
        }


        _controlSocket =
                std::make_unique<AsyncSocksProxySocket>(
                        control,
                        webrtc::SocketAddress(_proxy.host, _proxy.port),
                        _proxy.login,
                        _proxy.password,
                        3); // SOCKS5 UDP ASSOCIATE

        _controlSocket->SubscribeConnectEvent(this, [this](webrtc::Socket *socket) { onControlConnected(socket); });

        _controlSocket->SubscribeCloseEvent(this, [this](webrtc::Socket *socket, int error) { onControlClosed(socket, error); });

        // RFC1928: 0.0.0.0:0 означает "дай мне UDP association".
        in_addr anyAddress{};
        webrtc::IPAddress anyIp(anyAddress);

        const int result = _controlSocket->Connect(
                awg ? _udpSocket->GetLocalAddress() : webrtc::SocketAddress(anyIp, 0));

        if (result < 0) {
            RTC_LOG(LS_ERROR)
            << "QiQi SOCKS5 UDP: control Connect failed: "
            << _controlSocket->GetError();

            return false;
        }

        return true;
    }

    void onControlConnected(webrtc::Socket *socket) {
        const uint16_t relayPort =
                _controlSocket->GetBoundPort();

        if (relayPort == 0) {
            RTC_LOG(LS_ERROR)
            << "QiQi SOCKS5 UDP: proxy returned port 0";
            return;
        }

        // Mieru у нас локальный, поэтому BND.ADDR нам не интересен.
        // Берём его host и полученный BND.PORT.
        _relayAddress =
                webrtc::SocketAddress(_proxy.host, relayPort);

        _ready = true;

        auto pending = std::move(_pending);
        _pending.clear();

        for (auto &packet : pending) {
            sendNow(
                    packet.data.data(),
                    packet.data.size(),
                    packet.address,
                    packet.options);
        }

        NotifyReadyToSend(this);
    }

    void onControlClosed(webrtc::Socket *socket, int error) {
        RTC_LOG(LS_ERROR)
        << "QiQi SOCKS5 UDP: control connection closed, error="
        << error;

        _ready = false;
        _closed = true;
        _pending.clear();
        NotifyClosed(error);
    }

    int sendNow(
            const void *pv,
            size_t cb,
            const webrtc::SocketAddress &destination,
            const webrtc::AsyncSocketPacketOptions &options) {

        if (destination.family() != AF_INET) {
            RTC_LOG(LS_ERROR)
            << "QiQi SOCKS5 UDP: only IPv4 is implemented";

            SetError(EAFNOSUPPORT);
            return -1;
        }

        in_addr ipv4{};

        const std::string ip =
                destination.ipaddr().ToString();

        if (inet_pton(AF_INET, ip.c_str(), &ipv4) != 1) {
            SetError(EINVAL);
            return -1;
        }

        // RFC1928 UDP request:
        //
        // RSV RSV FRAG ATYP DST.ADDR DST.PORT DATA
        //
        std::vector<uint8_t> packet;
        packet.resize(10 + cb);

        packet[0] = 0;
        packet[1] = 0;
        packet[2] = 0; // FRAG
        packet[3] = 1; // IPv4

        memcpy(packet.data() + 4, &ipv4.s_addr, 4);

        const uint16_t port =
                htons(destination.port());

        memcpy(packet.data() + 8, &port, 2);

        memcpy(packet.data() + 10, pv, cb);

        const int result =
                _udpSocket->SendTo(
                        packet.data(),
                        packet.size(),
                        _relayAddress);

        if (result < 0) {
            return -1;
        }

        webrtc::SentPacketInfo sentPacket(
                options.packet_id,
                webrtc::TimeMillis(),
                options.info_signaled_after_sent);

        CopySocketInformationToPacketInfo(
                cb,
                *this,
                &sentPacket.info);

        NotifySentPacket(this, sentPacket);

        // WebRTC ожидает размер исходного payload, а не SOCKS envelope.
        return static_cast<int>(cb);
    }

    void onUdpRead(webrtc::Socket *socket) {
        RTC_DCHECK(socket == _udpSocket.get());

        webrtc::Socket::ReceiveBuffer receiveBuffer(_buffer);

        const int length =
                _udpSocket->RecvFrom(receiveBuffer);

        if (length <= 0 || receiveBuffer.source_address != _relayAddress) {
            return;
        }

        const auto& payload =
                receiveBuffer.payload;

        const uint8_t *data =
                payload.data();

        const size_t size =
                payload.size();

        // Минимальный IPv4 SOCKS5 UDP header = 10 байт.
        if (size < 10) {
            return;
        }

        if (data[0] != 0 ||
            data[1] != 0 ||
            data[2] != 0) {
            return;
        }

        // Пока Telegram даёт нам IPv4 endpoints.
        if (data[3] != 1) {
            RTC_LOG(LS_WARNING)
            << "QiQi SOCKS5 UDP: unsupported ATYP="
            << static_cast<int>(data[3]);

            return;
        }

        in_addr sourceAddress{};
        memcpy(&sourceAddress.s_addr, data + 4, 4);

        char addressBuffer[INET_ADDRSTRLEN] = {};

        if (!inet_ntop(
                AF_INET,
                &sourceAddress,
                addressBuffer,
                sizeof(addressBuffer))) {
            return;
        }

        uint16_t sourcePort;
        memcpy(&sourcePort, data + 8, 2);
        sourcePort = ntohs(sourcePort);

        webrtc::SocketAddress source(
                std::string(addressBuffer),
                sourcePort);

        NotifyPacketReceived(webrtc::ReceivedIpPacket(
                std::span(data + 10, size - 10), source,
                webrtc::Timestamp::Micros(webrtc::TimeMicros()), receiveBuffer.ecn));
    }

    void onUdpWrite(webrtc::Socket *socket) {
        if (_ready) {
            NotifyReadyToSend(this);
        }
    }

private:
    webrtc::SocketFactory *_factory = nullptr;
    Proxy _proxy;

    std::unique_ptr<webrtc::Socket> _udpSocket;
    std::unique_ptr<AsyncSocksProxySocket> _controlSocket;

    webrtc::Buffer _buffer;

    webrtc::SocketAddress _logicalAddress;
    webrtc::SocketAddress _relayAddress;

    std::deque<PendingPacket> _pending;

    bool _ready = false;
    bool _closed = false;
    int _error = 0;
};

// Build the SOCKS layer under WebRTC's existing TCP framing and TLS.
class Socks5TcpSocketFactory final : public webrtc::SocketFactory {
public:
    Socks5TcpSocketFactory(webrtc::SocketFactory *factory, const Proxy &proxy)
        : _factory(factory), _proxy(proxy) {
    }

    webrtc::Socket *CreateSocket(int family, int type) override {
        auto socket = _factory->Create(webrtc::SocketAddress(_proxy.host, _proxy.port).family(), type);
        if (!socket) {
            return nullptr;
        }
        return new AsyncSocksProxySocket(socket.release(),
            webrtc::SocketAddress(_proxy.host, _proxy.port), _proxy.login, _proxy.password);
    }

private:
    webrtc::SocketFactory *_factory;
    const Proxy &_proxy;
};

// network_standalone_reflectors: no socket of our own on the shared reflector network (0.1.2.3, WrappedNetworkManager)
// but the reflector's (port 12345, rebound to an ephemeral port).
class WrappedBasicPacketSocketFactory : public webrtc::PacketSocketFactory {
public:
    WrappedBasicPacketSocketFactory(webrtc::SocketFactory *factory, const std::optional<Proxy> &proxy,
                                  bool standaloneReflectorMode)
        : _impl(std::make_unique<webrtc::BasicPacketSocketFactory>(factory)),
          _rawSocketFactory(factory),
          _proxy(proxy),
          _standaloneReflectorMode(standaloneReflectorMode) {
    }

    virtual ~WrappedBasicPacketSocketFactory() {
    }

    virtual std::unique_ptr<webrtc::AsyncPacketSocket> CreateUdpSocket(const webrtc::Environment &env, const webrtc::SocketAddress &address, uint16_t min_port, uint16_t max_port) override {
        if (_standaloneReflectorMode && isSharedReflectorAddress(address) && address.port() != 12345) {
            return nullptr;
        }
        webrtc::SocketAddress updatedAddress = address;
        if (updatedAddress.port() == 12345) {
            updatedAddress.SetPort(0);
        }
        if (_proxy) {
            if (updatedAddress.family() != AF_INET) {
                return nullptr;
            }
            return std::unique_ptr<webrtc::AsyncPacketSocket>(Socks5UdpPacketSocket::Create(
                _rawSocketFactory, updatedAddress, min_port, max_port, *_proxy));
        }
        return _impl->CreateUdpSocket(env, updatedAddress, min_port, max_port);
    }

    virtual std::unique_ptr<webrtc::AsyncListenSocket> CreateServerTcpSocket(const webrtc::Environment &env, const webrtc::SocketAddress &local_address, uint16_t min_port, uint16_t max_port, int opts) override {
        if (_standaloneReflectorMode && isSharedReflectorAddress(local_address)) {
            return nullptr;
        }
        return _impl->CreateServerTcpSocket(env, local_address, min_port, max_port, opts);
    }

    virtual std::unique_ptr<webrtc::AsyncPacketSocket> CreateClientTcpSocket(const webrtc::Environment &env, const webrtc::SocketAddress &local_address, const webrtc::SocketAddress &remote_address, const webrtc::PacketSocketTcpOptions &tcp_options) override {
        if (_standaloneReflectorMode && isSharedReflectorAddress(local_address)) {
            return nullptr;
        }
        if (_proxy) {
            Socks5TcpSocketFactory socksFactory(_rawSocketFactory, *_proxy);
            webrtc::BasicPacketSocketFactory factory(&socksFactory);
            return factory.CreateClientTcpSocket(env, webrtc::SocketAddress("127.0.0.1", 0),
                remote_address, tcp_options);
        }
        return _impl->CreateClientTcpSocket(env, local_address, remote_address, tcp_options);
    }

    virtual std::unique_ptr<webrtc::AsyncPacketSocket> CreateClientUdpSocket(const webrtc::Environment &env, const webrtc::SocketAddress &local_address, const webrtc::SocketAddress &remote_address, uint16_t min_port, uint16_t max_port, const webrtc::PacketSocketTcpOptions &options) override {
        if (_standaloneReflectorMode && isSharedReflectorAddress(local_address)) {
            return nullptr;
        }
        if (_proxy) {
            if (options.opts & (OPT_DTLS | OPT_DTLS_INSECURE)) {
                return nullptr;
            }
            return CreateUdpSocket(env, local_address, min_port, max_port);
        }
        return _impl->CreateClientUdpSocket(env, local_address, remote_address, min_port, max_port, options);
    }

    virtual std::unique_ptr<webrtc::AsyncDnsResolverInterface> CreateAsyncDnsResolver() override {
        return _impl->CreateAsyncDnsResolver();
    }

private:
    static bool isSharedReflectorAddress(webrtc::SocketAddress const &address) {
        in_addr v4addr;
        inet_pton(AF_INET, "0.1.2.3", &v4addr);
        return address.ipaddr() == webrtc::IPAddress(v4addr);
    }

private:
    std::unique_ptr<webrtc::BasicPacketSocketFactory> _impl;
    webrtc::SocketFactory *_rawSocketFactory;
    std::optional<Proxy> _proxy;
    bool _standaloneReflectorMode = false;
};

class WrappedNetworkManager: public webrtc::NetworkManager {
public:
    WrappedNetworkManager(const webrtc::Environment &env, webrtc::NetworkMonitorFactory *networkMonitorFactory, webrtc::SocketFactory *socketFactory) {
        in_addr v4addr;
        inet_pton(AF_INET, "0.1.2.3", &v4addr);
        webrtc::IPAddress ipAddress(v4addr);
        _sharedReflectorNetwork = std::make_unique<webrtc::Network>(
            "shared-reflector-network",
            "shared-reflector-network",
            ipAddress,
            0,
            webrtc::AdapterType::ADAPTER_TYPE_UNKNOWN
        );
        _sharedReflectorNetwork->AddIP(ipAddress);
        
        _impl = std::make_unique<webrtc::BasicNetworkManager>(env, socketFactory, networkMonitorFactory);
        _impl->SubscribeNetworksChanged(this, [this] {
            NotifyNetworksChanged();
        });
        _impl->SubscribeError(this, [this] {
            NotifyError();
        });
    }
    
public:
    

    virtual void Initialize() override {
        _impl->Initialize();
    }

    virtual void StartUpdating() override {
        _impl->StartUpdating();
    }
    
    virtual void StopUpdating() override {
        _impl->StopUpdating();
    }

    virtual std::vector<const webrtc::Network *> GetNetworks() const override {
        //return _impl->GetNetworks();
        
        std::vector<const webrtc::Network *> result;
        result.push_back(_sharedReflectorNetwork.get());
        return result;
    }

    virtual EnumerationPermission enumeration_permission() const override {
        return _impl->enumeration_permission();
    }

    virtual std::vector<const webrtc::Network *> GetAnyAddressNetworks() override {
        return _impl->GetAnyAddressNetworks();
    }
    
    virtual void DumpNetworks() override {
        _impl->DumpNetworks();
    }
    
    bool GetDefaultLocalAddress(int family, webrtc::IPAddress *ipaddr) const override {
        return _impl->GetDefaultLocalAddress(family, ipaddr);
    }

    webrtc::MdnsResponderInterface* GetMdnsResponder() const override {
        return _impl->GetMdnsResponder();
    }

    virtual void set_vpn_list(const std::vector<webrtc::NetworkMask> &vpn) override {
        _impl->set_vpn_list(vpn);
    }
    
private:
    std::unique_ptr<webrtc::BasicNetworkManager> _impl;
    std::unique_ptr<webrtc::Network> _sharedReflectorNetwork;
};

// 13.0.0's mtproto media transport (network_use_mtproto): plain RTP over MtProtoDtlsTransport, which frames the wire
// as 13.0.0 does (each packet encrypted with the call key, an SCTP frame prefixed 0xdcdcdcdc) and is the DTLS
// transport the SCTP transport runs over.
class MtProtoRtpTransport : public webrtc::RtpTransport {
public:
    MtProtoRtpTransport(const webrtc::FieldTrialsView &fieldTrials, MtProtoDtlsTransport *packetTransport, std::function<void()> onWritableState) :
    webrtc::RtpTransport(true, fieldTrials),
    _onWritableState(std::move(onWritableState)) {
        SetRtpPacketTransport(packetTransport);
    }

    virtual bool IsSrtpActive() const override {
        return true;
    }

    virtual void OnWritableState(webrtc::PacketTransportInternal *packet_transport) override {
        webrtc::RtpTransport::OnWritableState(packet_transport);

        if (_onWritableState) {
            _onWritableState();
        }
    }

private:
    std::function<void()> _onWritableState;
};

}

// InstanceNetworking::connectionDescriptionFromCandidate: v2/InstanceNetworking.cpp (shared with the PeerConnection engines).

webrtc::CryptoOptions NativeNetworkingImpl::getDefaulCryptoOptions() {
    auto options = webrtc::CryptoOptions();
    options.srtp.enable_aes128_sha1_80_crypto_cipher = true;
    options.srtp.enable_gcm_crypto_suites = true;
    return options;
}

NativeNetworkingImpl::NativeNetworkingImpl(Configuration &&configuration) :
_env(configuration.env ? *configuration.env : webrtc::CreateEnvironment()),
_threads(std::move(configuration.threads)),
_isOutgoing(configuration.isOutgoing),
_encryptionKey(configuration.encryptionKey),
_enableStunMarking(configuration.enableStunMarking),
_enableTCP(configuration.enableTCP),
_enableP2P(configuration.enableP2P),
_rtcServers(configuration.rtcServers),
_proxy(configuration.proxy),
_customParameters(configuration.customParameters),
_stateUpdated(std::move(configuration.stateUpdated)),
_candidateGathered(std::move(configuration.candidateGathered)),
_transportMessageReceived(std::move(configuration.transportMessageReceived)),
_rtcpPacketReceived(std::move(configuration.rtcpPacketReceived)),
_dataChannelStateUpdated(configuration.dataChannelStateUpdated),
_dataChannelMessageReceived(configuration.dataChannelMessageReceived) {
    assert(_threads->getNetworkThread()->IsCurrent());
    
    _localIceParameters = PeerIceParameters(webrtc::CreateRandomString(webrtc::ICE_UFRAG_LENGTH), webrtc::CreateRandomString(webrtc::ICE_PWD_LENGTH), true);
    
    _localCertificate = webrtc::RTCCertificateGenerator::GenerateCertificate(webrtc::KeyParams(webrtc::KT_ECDSA), std::nullopt);
    
    _underlyingSocketFactory = _threads->getNetworkThread()->socketserver();
    
    if (_proxy) {
        _reflectorSocketFactory = std::make_unique<Socks5TcpSocketFactory>(_underlyingSocketFactory, *_proxy);
    }

    _networkMonitorFactory = PlatformInterface::SharedInstance()->createNetworkMonitorFactory();
    if (getCustomParameterBool(_customParameters, "network_standalone_reflectors")) {
        _socketFactory = std::make_unique<WrappedBasicPacketSocketFactory>(_underlyingSocketFactory, _proxy, true);
        _networkManager = std::make_unique<WrappedNetworkManager>(_env, _networkMonitorFactory.get(), _threads->getNetworkThread()->socketserver());
    } else {
        _socketFactory = std::make_unique<WrappedBasicPacketSocketFactory>(_underlyingSocketFactory, _proxy, false);
        _networkManager = std::make_unique<webrtc::BasicNetworkManager>(_env, _threads->getNetworkThread()->socketserver(), _networkMonitorFactory.get());
    }
    
    _asyncResolverFactory = std::make_unique<webrtc::BasicAsyncDnsResolverFactory>();
    
    if (getCustomParameterBool(_customParameters, "network_use_mtproto")) {
        
    } else {
        _dtlsSrtpTransport = std::make_unique<webrtc::DtlsSrtpTransport>(true, _env.field_trials());
        _dtlsSrtpTransport->SetDtlsTransports(nullptr, nullptr);
        _dtlsSrtpTransport->SubscribeReadyToSend(this, [this](bool value) {
            this->DtlsReadyToSend(value);
        });
        _dtlsSrtpTransport->SubscribeRtcpPacketReceived(this, [this](webrtc::CopyOnWriteBuffer packet, std::optional<webrtc::Timestamp> arrivalTime, webrtc::EcnMarking) {
            this->OnRtcpPacketReceived_n(std::move(packet), arrivalTime ? arrivalTime->us() : -1);
        });
    }
    resetDtlsSrtpTransport();
}

NativeNetworkingImpl::~NativeNetworkingImpl() {
    assert(_threads->getNetworkThread()->IsCurrent());

    RTC_LOG(LS_INFO) << "NativeNetworkingImpl::~NativeNetworkingImpl()";

    // Each transport goes before the one it runs over (the SCTP transport may still send as it closes).
    _dataChannelInterface.reset();
    _mtProtoRtpTransport.reset();
    _mtProtoDtlsTransport.reset();
    _dtlsSrtpTransport.reset();
    _dtlsTransport.reset();
    _iceTransport = nullptr;
    _transportChannel.reset();
    _asyncResolverFactory.reset();
    _portAllocator.reset();
    _networkManager.reset();
    _underlyingSocketFactory = nullptr;
    _socketFactory.reset();
    _networkMonitorFactory.reset();
}

void NativeNetworkingImpl::resetDtlsSrtpTransport() {
    if (_enableStunMarking) {
        _turnCustomizer.reset(new TurnCustomizerImpl());
    }
    
    bool standaloneReflectorMode = getCustomParameterBool(_customParameters, "network_standalone_reflectors");
    
    uint32_t standaloneReflectorRoleId = 0;
    if (standaloneReflectorMode) {
        if (_isOutgoing) {
            standaloneReflectorRoleId = 1;
        } else {
            standaloneReflectorRoleId = 2;
        }
    }
    
    _relayPortFactory.reset(new ReflectorRelayPortFactory(_rtcServers, standaloneReflectorMode, standaloneReflectorRoleId, _reflectorSocketFactory ? _reflectorSocketFactory.get() : _underlyingSocketFactory, getCustomParameterBoolDefaultTrue(_customParameters, "network_reflector_resolve_remote_candidate_ip")));

    _portAllocator.reset(new webrtc::BasicPortAllocator(_env, _networkManager.get(), _socketFactory.get(), _turnCustomizer.get(), _relayPortFactory.get()));

    uint32_t flags = _portAllocator->flags();
    
    if (getCustomParameterBool(_customParameters, "network_use_default_route")) {
        flags |= webrtc::PORTALLOCATOR_DISABLE_ADAPTER_ENUMERATION;
    }
    
    if (getCustomParameterBool(_customParameters, "network_enable_shared_socket")) {
        flags |= webrtc::PORTALLOCATOR_ENABLE_SHARED_SOCKET;
    }
    
    flags |=
        webrtc::PORTALLOCATOR_ENABLE_IPV6 |
        webrtc::PORTALLOCATOR_ENABLE_IPV6_ON_WIFI;

    if (!_enableTCP) {
        flags |= webrtc::PORTALLOCATOR_DISABLE_TCP;
    }
    
    if (_proxy || !_enableP2P) {
        flags |= webrtc::PORTALLOCATOR_DISABLE_UDP;
        flags |= webrtc::PORTALLOCATOR_DISABLE_STUN;
        uint32_t candidateFilter = _portAllocator->candidate_filter();
        candidateFilter &= ~(webrtc::CF_REFLEXIVE);
        _portAllocator->SetCandidateFilter(candidateFilter);
    }
    
    _portAllocator->set_step_delay(webrtc::kMinimumStepDelay);

    if (_proxy) {
        _portAllocator->SetCandidateFilter(webrtc::CF_RELAY);
    }

    _portAllocator->set_flags(flags);
    _portAllocator->Initialize();

    webrtc::ServerAddresses stunServers;
    std::vector<webrtc::RelayServerConfig> turnServers;

    for (auto &server : _rtcServers) {
        if (_proxy && !server.isTurn) {
            continue;
        }
        if (server.isTurn) {
            turnServers.push_back(webrtc::RelayServerConfig(
                webrtc::SocketAddress(server.host, server.port),
                server.login,
                server.password,
                server.isTcp ? webrtc::PROTO_TCP : webrtc::PROTO_UDP
            ));
        } else {
            webrtc::SocketAddress stunAddress = webrtc::SocketAddress(server.host, server.port);
            stunServers.insert(stunAddress);
        }
    }

    _portAllocator->SetConfiguration(stunServers, turnServers, 0, webrtc::NO_PRUNE, _turnCustomizer.get());

    webrtc::IceTransportInit iceTransportInit(_env);
    iceTransportInit.set_port_allocator(_portAllocator.get());
    iceTransportInit.set_async_dns_resolver_factory(_asyncResolverFactory.get());
    
    _transportChannel = webrtc::P2PTransportChannel::Create("transport", 0, std::move(iceTransportInit));

    webrtc::IceConfig iceConfig;
    iceConfig.continual_gathering_policy = webrtc::GATHER_CONTINUALLY;
    iceConfig.prioritize_most_likely_candidate_pairs = true;
    iceConfig.regather_on_failed_networks_interval = webrtc::kRegatherOnFailedNetworksInterval;

    if (getCustomParameterBool(_customParameters, "network_skip_initial_ping")) {
        iceConfig.presume_writable_when_fully_relayed = true;
    }
    _transportChannel->SetIceConfig(iceConfig);

    webrtc::IceParameters localIceParameters(
        _localIceParameters.ufrag,
        _localIceParameters.pwd,
        _localIceParameters.supportsRenomination
    );

    _transportChannel->SetIceParameters(localIceParameters);
    _transportChannel->SetIceRole(_isOutgoing ? webrtc::ICEROLE_CONTROLLING : webrtc::ICEROLE_CONTROLLED);
    _transportChannel->SetRemoteIceMode(webrtc::ICEMODE_FULL);

    _transportChannel->SubscribeCandidateGathered(this, [this](webrtc::IceTransportInternal *transport, const webrtc::Candidate &candidate) {
        candidateGathered(transport, candidate);
    });
    _transportChannel->SubscribeIceTransportStateChanged(this, [this](webrtc::IceTransportInternal *transport) {
        transportStateChanged(transport);
    });
    _transportChannel->SetCandidatePairChangeCallback([this](webrtc::CandidatePairChangeEvent const &event) {
        this->candidatePairChanged(event);
    });
    _transportChannel->SubscribeNetworkRouteChanged(this, [this](std::optional<webrtc::NetworkRoute> route) {
        transportRouteChanged(route);
    });

    _iceTransport = webrtc::make_ref_counted<webrtc::IceTransportWithPointer>(_transportChannel.get());

    if (getCustomParameterBool(_customParameters, "network_use_mtproto")) {
        _mtProtoDtlsTransport = std::make_unique<MtProtoDtlsTransport>(_iceTransport, _encryptionKey);
        _mtProtoRtpTransport = std::make_unique<MtProtoRtpTransport>(_env.field_trials(), _mtProtoDtlsTransport.get(), [this] {
            OnTransportWritableState_n(nullptr);
        });

        _mtProtoRtpTransport->SubscribeReadyToSend(this, [this](bool value) {
            this->DtlsReadyToSend(value);
        });
        _mtProtoRtpTransport->SubscribeRtcpPacketReceived(this, [this](webrtc::CopyOnWriteBuffer packet, std::optional<webrtc::Timestamp> arrivalTime, webrtc::EcnMarking) {
            this->OnRtcpPacketReceived_n(std::move(packet), arrivalTime ? arrivalTime->us() : -1);
        });
    } else {
        webrtc::CryptoOptions cryptoOptions = NativeNetworkingImpl::getDefaulCryptoOptions();
        _dtlsTransport = std::make_unique<webrtc::DtlsTransportInternalImpl>(_env, _iceTransport, cryptoOptions);

        _dtlsTransport->SubscribeWritableState(this, [this](webrtc::PacketTransportInternal *transport) {
            OnTransportWritableState_n(transport);
        });
        _dtlsTransport->SubscribeReceivingState(this, [this](webrtc::PacketTransportInternal *transport) {
            OnTransportReceivingState_n(transport);
        });

        _dtlsTransport->SetLocalCertificate(_localCertificate);

        _dtlsSrtpTransport->SetDtlsTransports(_dtlsTransport.get(), nullptr);
    }
}

void NativeNetworkingImpl::start() {
    _transportChannel->MaybeStartGathering();

    webrtc::DtlsTransportInternal *sctpPacketTransport = nullptr;
    if (_mtProtoDtlsTransport) {
        sctpPacketTransport = _mtProtoDtlsTransport.get();
    } else {
        sctpPacketTransport = _dtlsTransport.get();
    }
    
    const auto weak = std::weak_ptr<NativeNetworkingImpl>(shared_from_this());
    _dataChannelInterface.reset(new SctpDataChannelProviderInterfaceImpl(
        _env,
        sctpPacketTransport,
        _isOutgoing,
        [weak, threads = _threads](bool state) {
            assert(threads->getNetworkThread()->IsCurrent());
            const auto strong = weak.lock();
            if (!strong) {
                return;
            }
            strong->_dataChannelStateUpdated(state);
        },
        [weak, threads = _threads]() {
            assert(threads->getNetworkThread()->IsCurrent());
            const auto strong = weak.lock();
            if (!strong) {
                return;
            }
            //strong->restartDataChannel();
        },
        [weak, threads = _threads](std::string const &message) {
            assert(threads->getNetworkThread()->IsCurrent());
            const auto strong = weak.lock();
            if (!strong) {
                return;
            }
            strong->_dataChannelMessageReceived(message);
        },
        _threads
    ));
    
    _lastDisconnectedTimestamp = webrtc::TimeMillis();
    checkConnectionTimeout();
}

void NativeNetworkingImpl::stop() {
    // Each transport goes before the one it runs over; their callbacks go with them.
    _dataChannelInterface.reset();

    if (_dtlsSrtpTransport) {
        _dtlsSrtpTransport->SetDtlsTransports(nullptr, nullptr);
    }
    _mtProtoRtpTransport.reset();
    _mtProtoDtlsTransport.reset();
    _dtlsTransport.reset();
    _iceTransport = nullptr;
    _transportChannel.reset();
    _portAllocator.reset();

    _localIceParameters = PeerIceParameters(webrtc::CreateRandomString(webrtc::ICE_UFRAG_LENGTH), webrtc::CreateRandomString(webrtc::ICE_PWD_LENGTH), true);
    
    _localCertificate = webrtc::RTCCertificateGenerator::GenerateCertificate(webrtc::KeyParams(webrtc::KT_ECDSA), std::nullopt);
}

PeerIceParameters NativeNetworkingImpl::getLocalIceParameters() {
    return _localIceParameters;
}

std::unique_ptr<webrtc::SSLFingerprint> NativeNetworkingImpl::getLocalFingerprint() {
    auto certificate = _localCertificate;
    if (!certificate) {
        return nullptr;
    }
    return webrtc::SSLFingerprint::CreateFromCertificate(*certificate);
}

void NativeNetworkingImpl::setRemoteParams(PeerIceParameters const &remoteIceParameters, webrtc::SSLFingerprint *fingerprint, std::string const &sslSetup) {
    _remoteIceParameters = remoteIceParameters;

    webrtc::IceParameters parameters(
        remoteIceParameters.ufrag,
        remoteIceParameters.pwd,
        remoteIceParameters.supportsRenomination
    );

    _transportChannel->SetRemoteIceParameters(parameters);

    webrtc::SSLRole sslRole;
    if (sslSetup == "active") {
        sslRole = webrtc::SSLRole::SSL_SERVER;
    } else if (sslSetup == "passive") {
        sslRole = webrtc::SSLRole::SSL_CLIENT;
    } else {
        sslRole = _isOutgoing ? webrtc::SSLRole::SSL_CLIENT : webrtc::SSLRole::SSL_SERVER;
    }

    if (fingerprint) {
        if (_dtlsTransport) {
            _dtlsTransport->SetRemoteParameters(fingerprint->algorithm, fingerprint->digest.data(), fingerprint->digest.size(), sslRole);
        }
    }
    
    processPendingLocalStandaloneReflectorCandidates();
}

void NativeNetworkingImpl::addCandidates(std::vector<webrtc::Candidate> const &candidates) {
    bool standaloneReflectorMode = getCustomParameterBool(_customParameters, "network_standalone_reflectors");
    
    for (const auto &candidate : candidates) {
        if (standaloneReflectorMode) {
            if (absl::EndsWith(candidate.address().hostname(), ".reflector")) {
                continue;
            }
        }
        
        _transportChannel->AddRemoteCandidate(candidate);
    }
}

void NativeNetworkingImpl::sendDataChannelMessage(std::string const &message) {
    if (_dataChannelInterface) {
        _dataChannelInterface->sendDataChannelMessage(message);
    }
}

webrtc::RtpTransport *NativeNetworkingImpl::getRtpTransport() {
    if (_mtProtoRtpTransport) {
        return _mtProtoRtpTransport.get();
    } else {
        return _dtlsSrtpTransport.get();
    }
}

void NativeNetworkingImpl::checkConnectionTimeout() {
    const auto weak = std::weak_ptr<NativeNetworkingImpl>(shared_from_this());
    _threads->getNetworkThread()->PostDelayedTask([weak]() {
        auto strong = weak.lock();
        if (!strong) {
            return;
        }

        int64_t currentTimestamp = webrtc::TimeMillis();
        const int64_t maxTimeout = 20000;

        if (!strong->_isConnected && strong->_lastDisconnectedTimestamp + maxTimeout < currentTimestamp) {
            RTC_LOG(LS_INFO) << "NativeNetworkingImpl timeout " << (currentTimestamp - strong->_lastDisconnectedTimestamp) << " ms";
            
            strong->_isFailed = true;
            strong->notifyStateUpdated();
        }

        strong->checkConnectionTimeout();
    }, webrtc::TimeDelta::Millis(1000));
}

void NativeNetworkingImpl::candidateGathered(webrtc::IceTransportInternal *transport, const webrtc::Candidate &candidate) {
    assert(_threads->getNetworkThread()->IsCurrent());

    bool standaloneReflectorMode = getCustomParameterBool(_customParameters, "network_standalone_reflectors");
    if (standaloneReflectorMode && absl::EndsWith(candidate.address().hostname(), ".reflector")) {
        _pendingLocalStandaloneReflectorCandidates.push_back(candidate);
        
        if (_remoteIceParameters) {
            processPendingLocalStandaloneReflectorCandidates();
        }
    } else {
        _candidateGathered(candidate);
    }
}

void NativeNetworkingImpl::processPendingLocalStandaloneReflectorCandidates() {
    if (!_remoteIceParameters) {
        return;
    }
    
    auto candidates = _pendingLocalStandaloneReflectorCandidates;
    _pendingLocalStandaloneReflectorCandidates.clear();
    
    for (const auto &candidate : candidates) {
        auto remoteHostname = candidate.address().hostname();
        if (!remoteHostname.empty()) {
            uint32_t standaloneReflectorRoleId = 0;
            if (_isOutgoing) {
                standaloneReflectorRoleId = 1;
            } else {
                standaloneReflectorRoleId = 2;
            }
            
            std::string prefixFormat = "reflector-";
            std::string suffixFormat = "-" + std::to_string(standaloneReflectorRoleId) + ".reflector";
            if (!absl::StartsWith(remoteHostname, prefixFormat) || !absl::EndsWith(remoteHostname, suffixFormat)) {
                return;
            }
            
            auto startPosition = prefixFormat.size();
            auto tagString = remoteHostname.substr(startPosition, remoteHostname.size() - suffixFormat.size() - startPosition);
            
            std::stringstream tagStringStream(tagString);
            
            uint32_t resolvedServerId = 0;
            tagStringStream >> resolvedServerId;
            
            uint32_t remoteReflectorRoleId = 0;
            if (!_isOutgoing) {
                remoteReflectorRoleId = 1;
            } else {
                remoteReflectorRoleId = 2;
            }
            
            if (resolvedServerId != 0) {
                webrtc::Candidate remoteCandidate = candidate;
                webrtc::SocketAddress address = remoteCandidate.address();
                const auto remoteHost = "reflector-" + std::to_string(resolvedServerId) + "-" + std::to_string(remoteReflectorRoleId) + ".reflector";
                address.SetIP(remoteHost);
                address.SetResolvedIP(remoteCandidate.address().ipaddr());
                remoteCandidate.set_address(address);
                remoteCandidate.set_username(_remoteIceParameters->ufrag);
                remoteCandidate.set_password(_remoteIceParameters->pwd);
                _transportChannel->AddRemoteCandidate(remoteCandidate);
            }
        }
    }
}

void NativeNetworkingImpl::candidateGatheringState(webrtc::IceTransportInternal *transport) {
    assert(_threads->getNetworkThread()->IsCurrent());
}

void NativeNetworkingImpl::OnTransportWritableState_n(webrtc::PacketTransportInternal *transport) {
    assert(_threads->getNetworkThread()->IsCurrent());

    UpdateAggregateStates_n();
}
void NativeNetworkingImpl::OnTransportReceivingState_n(webrtc::PacketTransportInternal *transport) {
    assert(_threads->getNetworkThread()->IsCurrent());

    UpdateAggregateStates_n();
}

void NativeNetworkingImpl::DtlsReadyToSend(bool isReadyToSend) {
    UpdateAggregateStates_n();

    if (isReadyToSend) {
        const auto weak = std::weak_ptr<NativeNetworkingImpl>(shared_from_this());
        _threads->getNetworkThread()->PostTask([weak]() {
            const auto strong = weak.lock();
            if (!strong) {
                return;
            }
            strong->UpdateAggregateStates_n();
        });
    }
}

void NativeNetworkingImpl::transportStateChanged(webrtc::IceTransportInternal *transport) {
    UpdateAggregateStates_n();
}

void NativeNetworkingImpl::transportReadyToSend(webrtc::IceTransportInternal *transport) {
    assert(_threads->getNetworkThread()->IsCurrent());
}

void NativeNetworkingImpl::transportRouteChanged(std::optional<webrtc::NetworkRoute> route) {
    assert(_threads->getNetworkThread()->IsCurrent());
    
    if (route.has_value()) {
        /*webrtc::IceTransportStats iceTransportStats;
        if (_transportChannel->GetStats(&iceTransportStats)) {
        }*/
        
        RTC_LOG(LS_INFO) << "NativeNetworkingImpl route changed: " << route->DebugString();
        
        bool localIsWifi = route->local.adapter_type() == webrtc::AdapterType::ADAPTER_TYPE_WIFI;
        bool remoteIsWifi = route->remote.adapter_type() == webrtc::AdapterType::ADAPTER_TYPE_WIFI;
        
        RTC_LOG(LS_INFO) << "NativeNetworkingImpl is wifi: local=" << localIsWifi << ", remote=" << remoteIsWifi;
        
        std::string localDescription = route->local.uses_turn() ? "turn" : "p2p";
        std::string remoteDescription = route->remote.uses_turn() ? "turn" : "p2p";
        
        RouteDescription routeDescription(localDescription, remoteDescription);
        
        if (!_currentRouteDescription || routeDescription != _currentRouteDescription.value()) {
            _currentRouteDescription = std::move(routeDescription);
            notifyStateUpdated();
        }
    }
}

void NativeNetworkingImpl::candidatePairChanged(webrtc::CandidatePairChangeEvent const &event) {
    ConnectionDescription connectionDescription;
    
    connectionDescription.local = InstanceNetworking::connectionDescriptionFromCandidate(event.selected_candidate_pair.local);
    connectionDescription.remote = InstanceNetworking::connectionDescriptionFromCandidate(event.selected_candidate_pair.remote);
    
    if (!_currentConnectionDescription || _currentConnectionDescription.value() != connectionDescription) {
        _currentConnectionDescription = std::move(connectionDescription);
        notifyStateUpdated();
    }
}

void NativeNetworkingImpl::OnRtcpPacketReceived_n(webrtc::CopyOnWriteBuffer packet, int64_t packet_time_us) {
    if (_rtcpPacketReceived) {
        _rtcpPacketReceived(packet, packet_time_us);
    }
}

void NativeNetworkingImpl::UpdateAggregateStates_n() {
    assert(_threads->getNetworkThread()->IsCurrent());

    auto state = _transportChannel->GetIceTransportState();
    bool isConnected = false;
    switch (state) {
        case webrtc::IceTransportState::kConnected:
        case webrtc::IceTransportState::kCompleted:
            isConnected = true;
            break;
        default:
            break;
    }

    if (_mtProtoRtpTransport) {
        if (!_mtProtoRtpTransport->IsWritable(false)) {
            isConnected = false;
        }
    } else {
        if (!_dtlsSrtpTransport->IsWritable(false)) {
            isConnected = false;
        }
    }

    if (_isConnected != isConnected) {
        _isConnected = isConnected;
        
        if (!isConnected) {
            _lastDisconnectedTimestamp = webrtc::TimeMillis();
        }

        notifyStateUpdated();

        if (_dataChannelInterface) {
            _dataChannelInterface->updateIsConnected(isConnected);
        }
    }
}

void NativeNetworkingImpl::notifyStateUpdated() {
    NativeNetworkingImpl::State emitState;
    emitState.isReadyToSendData = _isConnected;
    emitState.route = _currentRouteDescription;
    emitState.connection = _currentConnectionDescription;
    emitState.isFailed = _isFailed;
    _stateUpdated(emitState);
}

void NativeNetworkingImpl::sctpReadyToSendData() {
}

} // namespace tgcalls
