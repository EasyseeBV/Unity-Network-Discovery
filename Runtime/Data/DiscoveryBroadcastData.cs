// DiscoveryBroadcastData.cs
using System;
using System.IO;
using UnityEngine;

namespace Network_Discovery
{
    public struct DiscoveryBroadcastData
    {
        public string AuthTokenHash;
        public long Timestamp;
        public string Nonce;
        public string MacAddress;

        public DiscoveryBroadcastData(string rawKey)
        {
            AuthTokenHash = CryptoHelper.EncryptString("authToken", rawKey);
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Nonce = Guid.NewGuid().ToString();
            MacAddress = string.Empty;
        }

        public DiscoveryBroadcastData(string rawKey, string macAddress)
        {
            AuthTokenHash = CryptoHelper.EncryptString("authToken", rawKey);
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Nonce = Guid.NewGuid().ToString();
            MacAddress = macAddress;
        }

        public byte[] Serialize(string sharedKey)
        {
            using var ms = new MemoryStream();
            using var writer = new BinaryWriter(ms);
            writer.Write(AuthTokenHash ?? "");
            writer.Write(Timestamp);
            writer.Write(Nonce ?? "");
            writer.Write(MacAddress ?? "");
            return CryptoHelper.EncryptBytes(ms.ToArray(), sharedKey);
        }

        public static bool TryDeserialize(byte[] encrypted, string sharedKey, out DiscoveryBroadcastData result)
        {
            result = default;
            byte[] plain = CryptoHelper.DecryptBytes(encrypted, sharedKey);
            if (plain == null || plain.Length == 0)
            {
                Debug.LogWarning("[DiscoveryBroadcastData] Decryption failed.");
                return false;
            }

            try
            {
                using var ms = new MemoryStream(plain);
                using var reader = new BinaryReader(ms);
                result.AuthTokenHash = reader.ReadString();
                result.Timestamp = reader.ReadInt64();
                result.Nonce = reader.ReadString();
                result.MacAddress = reader.ReadString();
                return true;
            }
            catch (Exception ex)
            {
                Debug.LogWarning($"[DiscoveryBroadcastData] Deserialization failed: {ex.Message}");
                return false;
            }
        }
    }
}
