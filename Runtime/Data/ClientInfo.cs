using System;

namespace Network_Discovery
{
    [System.Serializable]
    public struct ClientInfo
    {
        public string MacAddress;
        public long LastSeenTicks;
        /// <summary>
        /// An application-defined client identifier. Set this via RegisterClientConnection()
        /// with whatever ID your networking library assigns.
        /// </summary>
        public ulong CurrentClientId;
        public bool IsConnected;

        public DateTime LastSeen => new DateTime(LastSeenTicks);

        public ClientInfo(string mac)
        {
            MacAddress = mac;
            LastSeenTicks = DateTime.Now.Ticks;
            CurrentClientId = ulong.MaxValue;
            IsConnected = false;
        }

        public override string ToString()
            => $"MacAddress: {MacAddress}, LastSeen: {LastSeen}, CurrentClientId: {CurrentClientId}, IsConnected: {IsConnected}";
    }
}
