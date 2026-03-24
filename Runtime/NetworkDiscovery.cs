using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using UnityEngine;

namespace Network_Discovery
{
    [DefaultExecutionOrder(-100)]
    public class NetworkDiscovery : MonoBehaviour
    {
        public static NetworkDiscovery SingletonInstance { get; private set; }

        //========================================
        // Events
        //========================================

        /// <summary>
        /// Fired on the client when a server is discovered via UDP broadcast.
        /// Connect your networking library to the provided IP and port here.
        /// </summary>
        public static event Action<string, ushort> OnServerFound;

        /// <summary>
        /// Fired on the server when a client's discovery broadcast is processed.
        /// Provides the client's MAC address and IP at discovery time.
        /// </summary>
        public static event Action<string, string> OnClientMacAnnounced; // (mac, clientIP)

        /// <summary>
        /// Raised when a client is registered via RegisterClientConnection().
        /// </summary>
        public static event Action<ulong, string> OnClientConnection;

        /// <summary>
        /// Raised when a client is unregistered via RegisterClientDisconnection().
        /// </summary>
        public static event Action<string> OnClientDisconnection;

        public static event Action OnServerDisconnection;

        public static event Action<ulong, string> OnClientReconnection;

        //========================================
        // Serialized Inspector Fields
        //========================================
        [SerializeField]
        private bool singleton = false;

        [Header("Network Role")]
        [SerializeField]
        private NetworkRole role = NetworkRole.Server;

        [Header("Host Selection")]
        [Tooltip("Leave empty for auto-detect, use 0.0.0.0 to bind all adapters, "
                 + "or enter the exact IPv4 address the server should use.")]
        [SerializeField]
        public string specificHostIP = "0.0.0.0";

        [Header("Game Port")]
        [Tooltip("The port your networking server listens on. This is reported to clients during discovery.")]
        [SerializeField]
        private ushort gamePort = 7777;

        [Header("Broadcast Port")]
        [SerializeField]
        private ushort port = 47777;

        [Header("Timing")]
        [SerializeField]
        private float serverBroadcastDelay = 3f;

        [SerializeField]
        private float clientBroadcastDelay = 3f;

        [SerializeField]
        private float clientBroadcastPingInterval = 3f;

        [Header("Discovery Options")]
        [SerializeField]
        private bool autoStart = true;

        [SerializeField]
        private bool autoReconnect = true;

        [SerializeField]
        private bool stopDiscoveryOnConnect = true;

        [SerializeField]
        private int maxBroadcastAttempts = 0;

        [Header("Client Registry (Optional)")]
        [SerializeField]
        private bool enableClientRegistry = true;

#if UNITY_EDITOR
        [SerializeField]
        private List<ClientInfo> editorClientRegistry;
#endif

        private string _hostingIPAddress;

        #region Public Properties

        public bool Singleton
        {
            get => singleton;
            set => singleton = value;
        }

        public NetworkRole Role
        {
            get => role;
            set => role = value;
        }

        /// <summary>
        /// The port your networking server listens on. Reported to clients during discovery.
        /// </summary>
        public ushort GamePort
        {
            get => gamePort;
            set => gamePort = value;
        }

        /// <summary>
        /// A shared key used for encryption of discovery packets.
        /// Must match between server and all clients.
        /// </summary>
        public static string SharedKey { get; set; } = "mySecretKey";

        public ushort Port
        {
            get => port;
            set => port = value;
        }

        public bool AutoStart
        {
            get => autoStart;
            set => autoStart = value;
        }

        public bool AutoReconnect
        {
            get => autoReconnect;
            set => autoReconnect = value;
        }

        public bool EnableClientRegistry
        {
            get => enableClientRegistry;
            set => enableClientRegistry = value;
        }

        public bool StopDiscoveryOnConnect
        {
            get => stopDiscoveryOnConnect;
            set => stopDiscoveryOnConnect = value;
        }

        public float ClientBroadcastDelay
        {
            get => clientBroadcastDelay;
            set => clientBroadcastDelay = value;
        }

        public float ClientBroadcastPingInterval
        {
            get => clientBroadcastPingInterval;
            set => clientBroadcastPingInterval = value;
        }

        public float ServerBroadcastDelay
        {
            get => serverBroadcastDelay;
            set => serverBroadcastDelay = value;
        }

        public int MaxBroadcastAttempts
        {
            get => maxBroadcastAttempts;
            set => maxBroadcastAttempts = value;
        }

        public bool IsClient { get; private set; }
        public bool IsServer { get; private set; }

        /// <summary>
        /// Set this to let NetworkDiscovery know whether you're currently connected,
        /// so it knows when to stop client broadcasting.
        /// Example: networkDiscovery.IsConnected = () => myNetManager.IsConnected;
        /// </summary>
        public Func<bool> IsConnected { get; set; }

        #endregion

        //========================================
        // Private Fields
        //========================================
        private readonly Dictionary<ulong, string> _pidToMac = new();
        private readonly Dictionary<string, ClientInfo> _clientRegistry = new();
        private readonly NonceManager _nonceManager = new();
        private CancellationTokenSource _cancellationTokenSource;
        private UdpClient _client;
        private NetworkReachability _lastReachability;
        private static string _cachedMacAddress;

        //////////////////////////////////////////////////////////////////////////////////
        // Unity Lifecycle
        //////////////////////////////////////////////////////////////////////////////////

        private void OnEnable()
        {
            if (singleton)
            {
                if (SingletonInstance != null)
                    return;

                SingletonInstance = this;
                DontDestroyOnLoad(gameObject);
            }
        }

        private void Start()
        {
            if (autoStart)
                StartConnection();
        }

        private void OnDisable()
        {
            StopAllCoroutines();
            StopDiscovery();
        }

        //////////////////////////////////////////////////////////////////////////////////
        // Connection
        //////////////////////////////////////////////////////////////////////////////////

        /// <summary>
        /// Starts hosting (server/host role) or client broadcasting depending on the configured Role.
        /// Call this manually or rely on AutoStart.
        /// </summary>
        public void StartConnection()
        {
            StopAllCoroutines();
            _lastReachability = Application.internetReachability;

            if (_lastReachability == NetworkReachability.NotReachable)
                Debug.LogWarning("[NetworkDiscovery] No active network connection.");

            if (role == NetworkRole.Server || role == NetworkRole.Host)
                HostGame();
            else
                StartCoroutine(ClientBroadcastCR());

            if (autoReconnect)
                StartCoroutine(NetworkReachabilityCheckCR());
        }

        private void HostGame()
        {
            string hostIp = specificHostIP?.Trim();
            bool bindAny = hostIp == "0.0.0.0";

            if (string.IsNullOrWhiteSpace(hostIp) || (!bindAny && !IPAddress.TryParse(hostIp, out _)))
                hostIp = GetLocalIPAddress();

            _hostingIPAddress = bindAny ? "0.0.0.0" : hostIp;

            Debug.Log($"[NetworkDiscovery] Hosting on {(bindAny ? "ALL adapters" : hostIp)}:{gamePort}");
            StartCoroutine(StartDiscovery(true, serverBroadcastDelay));
        }

        private IEnumerator ClientBroadcastCR()
        {
            yield return StartCoroutine(StartDiscovery(false, clientBroadcastDelay));

            var wait = new WaitForSeconds(clientBroadcastPingInterval);
            int attemptCounter = 0;

            while (IsConnected?.Invoke() != true)
            {
                if (maxBroadcastAttempts > 0 && attemptCounter >= maxBroadcastAttempts)
                {
                    Debug.Log("[NetworkDiscovery] Max broadcast attempts reached, giving up.");
                    break;
                }

                attemptCounter++;
                Debug.Log($"[NetworkDiscovery] Sending client broadcast (attempt #{attemptCounter})...");
                ClientBroadcast(CreateBroadcastData());

                yield return wait;
            }

            if (stopDiscoveryOnConnect && IsConnected?.Invoke() == true)
            {
                StopDiscovery();
                Debug.Log("[NetworkDiscovery] Found server; discovery stopped.");
            }
        }

        //////////////////////////////////////////////////////////////////////////////////
        // Network Discovery & Broadcast
        //////////////////////////////////////////////////////////////////////////////////

        private IEnumerator StartDiscovery(bool serverMode, float initialDelay = 0f)
        {
            StopDiscovery();
            IsServer = serverMode;
            IsClient = !serverMode;

            yield return new WaitForSeconds(initialDelay);
            _cancellationTokenSource = new CancellationTokenSource();

            Socket udpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            udpSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udpSocket.ExclusiveAddressUse = false;
            udpSocket.Bind(new IPEndPoint(IPAddress.Any, serverMode ? port : 0));

            _client = new UdpClient { Client = udpSocket, EnableBroadcast = true, MulticastLoopback = false };
            _ = ListenAsync(_cancellationTokenSource.Token, serverMode ? ReceiveBroadcastAsync : ReceiveResponseAsync);

            Debug.Log($"[NetworkDiscovery] Started in {(serverMode ? "Server" : "Client")} mode on port {Port}.");
        }

        private void StopDiscovery()
        {
            _client?.Close();
            _client?.Dispose();
            _client = null;

            _cancellationTokenSource?.Cancel();
            _cancellationTokenSource?.Dispose();
            _cancellationTokenSource = null;

            IsServer = false;
            IsClient = false;
        }

        private void ClientBroadcast(DiscoveryBroadcastData broadcast)
        {
            if (!IsClient)
                throw new InvalidOperationException("Cannot send client broadcast when not in client mode.");

            byte[] payload = broadcast.Serialize(SharedKey);
            byte[] packet = BuildPacket(MessageType.BroadCast, payload);

            IPEndPoint endPoint = new IPEndPoint(IPAddress.Broadcast, port);
            _client?.SendAsync(packet, packet.Length, endPoint);
        }

        private async Task ListenAsync(CancellationToken token, Func<Task> onReceiveTask)
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await onReceiveTask();
                }
                catch (ObjectDisposedException) { break; }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    Debug.LogError($"[NetworkDiscovery] Error in ListenAsync: {ex}");
                }
            }
        }

        private async Task ReceiveResponseAsync()
        {
            UdpReceiveResult udpResult = await _client.ReceiveAsync();
            try
            {
                if (!TryReadPacket(udpResult.Buffer, MessageType.Response, out byte[] payload))
                    return;

                if (DiscoveryResponseData.TryDeserialize(payload, SharedKey, out var response))
                    ResponseReceived(udpResult.RemoteEndPoint, response);
            }
            catch (Exception e)
            {
                Debug.LogError($"[NetworkDiscovery] Failed to receive response: {e}");
            }
        }

        private async Task ReceiveBroadcastAsync()
        {
            UdpReceiveResult udpResult = await _client.ReceiveAsync();
            try
            {
                if (!TryReadPacket(udpResult.Buffer, MessageType.BroadCast, out byte[] payload))
                    return;

                if (!DiscoveryBroadcastData.TryDeserialize(payload, SharedKey, out var broadcast))
                    return;

                if (ProcessBroadcastImpl(udpResult.RemoteEndPoint, broadcast, out var response))
                    SendResponse(response, udpResult.RemoteEndPoint);
            }
            catch (Exception e)
            {
                Debug.LogError($"[NetworkDiscovery] Failed to receive broadcast: {e}");
            }
        }

        private void SendResponse(DiscoveryResponseData response, IPEndPoint endPoint)
        {
            byte[] payload = response.Serialize(SharedKey);
            byte[] packet = BuildPacket(MessageType.Response, payload);
            _client?.SendAsync(packet, packet.Length, endPoint);
        }

        private bool ProcessBroadcastImpl(IPEndPoint sender, DiscoveryBroadcastData broadcast,
            out DiscoveryResponseData response)
        {
            string expected = CryptoHelper.EncryptString("authToken", SharedKey);
            if (broadcast.AuthTokenHash != expected)
            {
                response = default;
                return false;
            }

            if (!_nonceManager.ValidateAndStoreNonce(broadcast.Nonce, broadcast.Timestamp))
            {
                response = default;
                return false;
            }

            string replyIp = (_hostingIPAddress != "0.0.0.0" && !string.IsNullOrEmpty(_hostingIPAddress))
                ? _hostingIPAddress
                : GetLocalAddressFor(sender);

            response = new DiscoveryResponseData(SharedKey, gamePort, replyIp);

            if (enableClientRegistry && !string.IsNullOrEmpty(broadcast.MacAddress))
            {
                string mac = broadcast.MacAddress;
                if (!_clientRegistry.ContainsKey(mac))
                    _clientRegistry[mac] = new ClientInfo(mac);

                string clientIp = sender.Address.ToString();
                OnClientMacAnnounced?.Invoke(mac, clientIp);

#if UNITY_EDITOR
                editorClientRegistry = _clientRegistry.Values.ToList();
#endif
            }

            return true;
        }

        private void ResponseReceived(IPEndPoint sender, DiscoveryResponseData response)
        {
            string expected = CryptoHelper.EncryptString("authToken", SharedKey);
            if (response.AuthTokenHash != expected) return;

            if (IsConnected?.Invoke() == true) return;

            if (string.IsNullOrEmpty(response.ServerAddress) || !IPAddress.TryParse(response.ServerAddress, out _))
                return;

            OnServerFound?.Invoke(response.ServerAddress, response.Port);
        }

        //////////////////////////////////////////////////////////////////////////////////
        // Packet Encoding
        //////////////////////////////////////////////////////////////////////////////////

        private static byte[] BuildPacket(MessageType type, byte[] payload)
        {
            using var ms = new MemoryStream();
            using var writer = new BinaryWriter(ms);
            writer.Write((byte)type);
            writer.Write(payload.Length);
            writer.Write(payload);
            return ms.ToArray();
        }

        private static bool TryReadPacket(byte[] data, MessageType expectedType, out byte[] payload)
        {
            payload = null;
            try
            {
                using var ms = new MemoryStream(data);
                using var reader = new BinaryReader(ms);
                byte msgType = reader.ReadByte();
                if (msgType != (byte)expectedType) return false;
                int length = reader.ReadInt32();
                payload = reader.ReadBytes(length);
                return payload.Length == length;
            }
            catch { return false; }
        }

        //////////////////////////////////////////////////////////////////////////////////
        // Client Registry
        //////////////////////////////////////////////////////////////////////////////////

        public bool TryGetClientInfoById(ulong clientId, out ClientInfo clientInfo)
        {
            clientInfo = default;
            return _pidToMac.TryGetValue(clientId, out string mac)
                   && _clientRegistry.TryGetValue(mac, out clientInfo);
        }

        /// <summary>
        /// Call this from your networking layer when a client successfully connects,
        /// to register them in the client registry.
        /// </summary>
        public void RegisterClientConnection(ulong clientId, string mac)
        {
            if (!enableClientRegistry) return;

            if (_clientRegistry.TryGetValue(mac, out var info))
            {
                info.LastSeenTicks = DateTime.UtcNow.Ticks;
                info.CurrentClientId = clientId;
                info.IsConnected = true;
                _clientRegistry[mac] = info;
                OnClientReconnection?.Invoke(clientId, mac);
            }
            else
            {
                _clientRegistry[mac] = new ClientInfo(mac)
                {
                    LastSeenTicks = DateTime.UtcNow.Ticks,
                    CurrentClientId = clientId,
                    IsConnected = true
                };
            }

            if (_pidToMac.TryGetValue(clientId, out var oldMac) && oldMac != mac)
                _clientRegistry.Remove(oldMac);

            _pidToMac[clientId] = mac;
            OnClientConnection?.Invoke(clientId, mac);

#if UNITY_EDITOR
            editorClientRegistry = _clientRegistry.Values.ToList();
#endif
        }

        /// <summary>
        /// Call this from your networking layer when a client disconnects,
        /// to update the client registry.
        /// </summary>
        public void RegisterClientDisconnection(ulong clientId)
        {
            if (!enableClientRegistry) return;

            if (TryGetClientInfoById(clientId, out ClientInfo info))
            {
                info.IsConnected = false;
                info.LastSeenTicks = DateTime.Now.Ticks;
                _clientRegistry[info.MacAddress] = info;
                OnClientDisconnection?.Invoke(info.MacAddress);

#if UNITY_EDITOR
                editorClientRegistry = _clientRegistry.Values.ToList();
#endif
            }
        }

        //////////////////////////////////////////////////////////////////////////////////
        // Network Reachability
        //////////////////////////////////////////////////////////////////////////////////

        private IEnumerator NetworkReachabilityCheckCR()
        {
            var wait = new WaitForSecondsRealtime(2f);
            while (true)
            {
                var current = Application.internetReachability;
                if (current != _lastReachability)
                {
                    var previous = _lastReachability;
                    _lastReachability = current;

                    if (autoReconnect &&
                        role == NetworkRole.Client &&
                        previous == NetworkReachability.NotReachable &&
                        current != NetworkReachability.NotReachable &&
                        IsConnected?.Invoke() != true)
                    {
                        yield return new WaitForSeconds(0.5f);
                        StartConnection();
                    }
                }
                yield return wait;
            }
        }

        //////////////////////////////////////////////////////////////////////////////////
        // Utility
        //////////////////////////////////////////////////////////////////////////////////

        private string GetLocalIPAddress()
        {
            try
            {
                var nics = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                                n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                                n.NetworkInterfaceType != NetworkInterfaceType.Tunnel);

                var gwNic = nics.FirstOrDefault(n =>
                    n.GetIPProperties().GatewayAddresses
                        .Any(g => g?.Address?.AddressFamily == AddressFamily.InterNetwork &&
                                  !g.Address.Equals(IPAddress.Any)));

                IEnumerable<NetworkInterface> ordered = gwNic != null ? new[] { gwNic } : nics;
                ordered = ordered
                    .OrderByDescending(n => n.NetworkInterfaceType == NetworkInterfaceType.Ethernet)
                    .ThenByDescending(n => n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
                    .ThenByDescending(n => n.Speed);

                foreach (var nic in ordered)
                {
                    var ip = nic.GetIPProperties().UnicastAddresses
                        .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);
                    if (ip != null)
                        return ip.Address.ToString();
                }
            }
            catch (Exception ex)
            {
                Debug.LogWarning($"[NetworkDiscovery] IP detection failed: {ex.Message}");
            }

            return "127.0.0.1";
        }

        private string GetLocalAddressFor(IPEndPoint remote)
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces()
                         .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                                     n.Supports(NetworkInterfaceComponent.IPv4)))
            {
                foreach (var uni in nic.GetIPProperties().UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork || uni.IPv4Mask == null)
                        continue;

                    byte[] addr = uni.Address.GetAddressBytes();
                    byte[] mask = uni.IPv4Mask.GetAddressBytes();
                    byte[] rem = remote.Address.GetAddressBytes();

                    bool sameSubnet = true;
                    for (int i = 0; i < 4; i++)
                    {
                        if ((addr[i] & mask[i]) != (rem[i] & mask[i]))
                        {
                            sameSubnet = false;
                            break;
                        }
                    }

                    if (sameSubnet)
                        return uni.Address.ToString();
                }
            }

            return _hostingIPAddress;
        }

        private DiscoveryBroadcastData CreateBroadcastData()
        {
            return enableClientRegistry
                ? new DiscoveryBroadcastData(SharedKey, GetMacAddress())
                : new DiscoveryBroadcastData(SharedKey);
        }

        private string GetMacAddress()
        {
            if (!string.IsNullOrEmpty(_cachedMacAddress))
                return _cachedMacAddress;

            try
            {
                var interfaces = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n =>
                        n.OperationalStatus == OperationalStatus.Up &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Tunnel);

                foreach (var nic in interfaces)
                {
                    var physical = nic.GetPhysicalAddress();
                    if (physical != null)
                    {
                        string mac = physical.ToString().Replace(":", "").Replace("-", "").ToUpperInvariant();
                        if (mac.Length == 12)
                        {
                            _cachedMacAddress = mac;
                            return _cachedMacAddress;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Debug.LogWarning("[NetworkDiscovery] Failed to get real MAC address: " + ex.Message);
            }

            try
            {
                string deviceId = SystemInfo.deviceUniqueIdentifier;
                if (!string.IsNullOrEmpty(deviceId))
                {
                    using var sha = SHA256.Create();
                    byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(deviceId));
                    var sb = new StringBuilder(12);
                    for (int i = 0; i < 6; i++)
                        sb.Append(hash[i].ToString("X2"));
                    string pseudoMac = sb.ToString();
                    if (pseudoMac.Length == 12)
                    {
                        _cachedMacAddress = pseudoMac;
                        return _cachedMacAddress;
                    }
                }
            }
            catch (Exception ex)
            {
                Debug.LogWarning("[NetworkDiscovery] Failed to generate pseudo-MAC from device ID: " + ex.Message);
            }

            try
            {
                byte[] bytes = new byte[6];
                using var rng = RandomNumberGenerator.Create();
                rng.GetBytes(bytes);
                bytes[0] |= 0x02; // locally administered
                bytes[0] &= 0xFE; // unicast
                var sb = new StringBuilder(12);
                for (int i = 0; i < 6; i++)
                    sb.Append(bytes[i].ToString("X2"));
                _cachedMacAddress = sb.ToString();
                return _cachedMacAddress;
            }
            catch (Exception ex)
            {
                Debug.LogError("[NetworkDiscovery] Failed to generate random fallback MAC: " + ex.Message);
            }

            _cachedMacAddress = "020000000000";
            return _cachedMacAddress;
        }

        private enum MessageType : byte
        {
            BroadCast,
            Response
        }
    }
}
