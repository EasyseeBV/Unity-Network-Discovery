// DiscoveryBroadcastData.cs
using System;
using Unity.Collections;
using Unity.Netcode;
using UnityEngine;

namespace Network_Discovery
{
    public struct DiscoveryBroadcastData : INetworkSerializable
    {
        public string AuthTokenHash;
        public long Timestamp;
        public string Nonce;
        public string UniqueId;

        public DiscoveryBroadcastData(string rawKey)
        {
            AuthTokenHash = CryptoHelper.EncryptString("authToken", rawKey);
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Nonce = Guid.NewGuid().ToString();
            UniqueId = string.Empty;
            _encryptedPayload = null;
        }

        public DiscoveryBroadcastData(string rawKey, string uniqueId)
        {
            AuthTokenHash = CryptoHelper.EncryptString("authToken", rawKey);
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Nonce = Guid.NewGuid().ToString();
            UniqueId = uniqueId;
            _encryptedPayload = null;
        }

        private byte[] _encryptedPayload;

        public void NetworkSerialize<T>(BufferSerializer<T> serializer) where T : IReaderWriter
        {
            string key = NetworkDiscovery.SharedKey;
            if (serializer.IsWriter)
            {
                using (var tempWriter = new FastBufferWriter(256, Allocator.Temp))
                {
                    tempWriter.WriteValueSafe(AuthTokenHash);
                    tempWriter.WriteValueSafe(Timestamp);
                    tempWriter.WriteValueSafe(Nonce);
                    tempWriter.WriteValueSafe(UniqueId);

                    byte[] plainData = tempWriter.ToArray();
                    _encryptedPayload = CryptoHelper.EncryptBytes(plainData, key);

                    int length = _encryptedPayload.Length;
                    serializer.SerializeValue(ref length);
                    serializer.SerializeValue(ref _encryptedPayload);
                }
            }
            else
            {
                int length = 0;
                serializer.SerializeValue(ref length);
                if (_encryptedPayload == null || _encryptedPayload.Length != length)
                    _encryptedPayload = new byte[length];
                serializer.SerializeValue(ref _encryptedPayload);

                byte[] plainData = CryptoHelper.DecryptBytes(_encryptedPayload, key);
                if (plainData == null)
                {
                    AuthTokenHash = "";
                    Timestamp = 0;
                    Nonce = "";
                    UniqueId = "";
                    Debug.LogWarning("[DiscoveryBroadcastData] Decryption failed; using defaults.");
                    return;
                }

                using (var tempReader = new FastBufferReader(plainData, Allocator.Temp))
                {
                    tempReader.ReadValueSafe(out AuthTokenHash);
                    tempReader.ReadValueSafe(out Timestamp);
                    tempReader.ReadValueSafe(out Nonce);
                    tempReader.ReadValueSafe(out UniqueId);
                }
            }
        }
    }
}