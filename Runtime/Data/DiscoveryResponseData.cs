// DiscoveryResponseData.cs
using System;
using System.IO;
using UnityEngine;

namespace Network_Discovery
{
    public struct DiscoveryResponseData
    {
        public ushort Port;
        public string ServerAddress;
        public string AuthTokenHash;

        public DiscoveryResponseData(string rawKey, ushort port, string serverAddress)
        {
            AuthTokenHash = CryptoHelper.EncryptString("authToken", rawKey);
            Port = port;
            ServerAddress = serverAddress;
        }

        public byte[] Serialize(string sharedKey)
        {
            using var ms = new MemoryStream();
            using var writer = new BinaryWriter(ms);
            writer.Write(Port);
            writer.Write(ServerAddress ?? "");
            writer.Write(AuthTokenHash ?? "");
            return CryptoHelper.EncryptBytes(ms.ToArray(), sharedKey);
        }

        public static bool TryDeserialize(byte[] encrypted, string sharedKey, out DiscoveryResponseData result)
        {
            result = default;
            byte[] plain = CryptoHelper.DecryptBytes(encrypted, sharedKey);
            if (plain == null || plain.Length == 0)
            {
                Debug.LogWarning("[DiscoveryResponseData] Decryption failed.");
                return false;
            }

            try
            {
                using var ms = new MemoryStream(plain);
                using var reader = new BinaryReader(ms);
                result.Port = reader.ReadUInt16();
                result.ServerAddress = reader.ReadString();
                result.AuthTokenHash = reader.ReadString();
                return true;
            }
            catch (Exception ex)
            {
                Debug.LogWarning($"[DiscoveryResponseData] Deserialization failed: {ex.Message}");
                return false;
            }
        }
    }
}
