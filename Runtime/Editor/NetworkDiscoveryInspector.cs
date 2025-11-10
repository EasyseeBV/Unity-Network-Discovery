#if UNITY_EDITOR
using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using UnityEditor;
using UnityEngine;
using Unity.Netcode;
using Unity.Netcode.Transports.UTP;
using Network_Discovery; // your runtime namespace

[CustomEditor(typeof(NetworkDiscovery))]
public class NetworkDiscoveryInspector : Editor
{
    // Cached reflection
    private FieldInfo _fiClientRegistry;          // Dictionary<string, ClientInfo>
    private FieldInfo _fiPidToMac;                // Dictionary<ulong, string>
    private FieldInfo _fiHostingIp;               // string hostingIPAddress
    private FieldInfo _fiEditorClientRegistry;    // List<ClientInfo> (UNITY_EDITOR only)
    private MethodInfo _miStopDiscovery;          // private void StopDiscovery()

    // Repaint triggers from network events
    private bool _hookedEvents;

    private GUIStyle _headerStyle;
    private GUIStyle _tagStyle;
    private Vector2 _clientsScroll;

    private void OnEnable()
    {
        var t = typeof(NetworkDiscovery);
        _fiClientRegistry       = t.GetField("_clientRegistry", BindingFlags.Instance | BindingFlags.NonPublic);
        _fiPidToMac             = t.GetField("_pidToMac", BindingFlags.Instance | BindingFlags.NonPublic);
        _fiHostingIp            = t.GetField("hostingIPAddress", BindingFlags.Instance | BindingFlags.NonPublic);
        _fiEditorClientRegistry = t.GetField("editorClientRegistry", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.FlattenHierarchy);
        _miStopDiscovery        = t.GetMethod("StopDiscovery", BindingFlags.Instance | BindingFlags.NonPublic);

        // Subscribe once per inspector instance
        HookRuntimeEvents();

        _headerStyle = new GUIStyle(EditorStyles.boldLabel) { fontSize = 12 };
        _tagStyle = new GUIStyle(EditorStyles.miniBoldLabel)
        {
            padding = new RectOffset(6, 6, 2, 2)
        };
    }

    private void OnDisable()
    {
        UnhookRuntimeEvents();
    }

    public override void OnInspectorGUI()
    {
        var nd = (NetworkDiscovery)target;
        if (nd == null) return;

        // Draw the default serialized fields (nice to keep tweakables)
        DrawDefaultFoldout(nd);

        EditorGUILayout.Space(8);
        DrawSeparator();
        EditorGUILayout.LabelField("Runtime Status", _headerStyle);

        var nm = nd.NetworkManager;
        var ut = nd.Transport;

        using (new EditorGUI.DisabledScope(true))
        {
            EditorGUILayout.EnumPopup("Role", nd.Role);
            EditorGUILayout.Toggle("Is Server Mode", nd.IsServer);
            EditorGUILayout.Toggle("Is Client Mode", nd.IsClient);

            if (nm)
            {
                EditorGUILayout.Toggle("NetworkManager Listening", nm.IsListening);
                EditorGUILayout.Toggle("Is Server (Netcode)", nm.IsServer);
                EditorGUILayout.Toggle("Is Client (Netcode)", nm.IsClient);
                EditorGUILayout.Toggle("Is Host (Netcode)", nm.IsHost);
            }

            if (ut != null)
            {
                EditorGUILayout.TextField("Transport Address", ut.ConnectionData.Address);
                EditorGUILayout.IntField("Transport Port", ut.ConnectionData.Port);
            }

            var hostIp = SafeGet<string>(_fiHostingIp, nd) ?? "(unknown)";
            EditorGUILayout.TextField("Hosting / Bind IP", hostIp);
            EditorGUILayout.IntField("Discovery Port", nd.Port);
        }

        DrawConnectionCounts(nm);

        EditorGUILayout.Space(8);
        DrawSeparator();
        EditorGUILayout.LabelField("Client Registry", _headerStyle);

        var rows = FetchClientRows(nd);
        DrawClientTable(rows);

        EditorGUILayout.Space(8);
        DrawSeparator();
        DrawActions(nd, nm);
    }

    // ---------- UI Sections ----------

    private void DrawDefaultFoldout(NetworkDiscovery nd)
    {
        EditorGUILayout.LabelField("Configuration (serialized)", _headerStyle);
        EditorGUI.BeginChangeCheck();
        base.OnInspectorGUI(); // keep your serialized knobs visible/tweakable
        if (EditorGUI.EndChangeCheck())
        {
            // ensure repaint
            Repaint();
        }
    }

    private void DrawConnectionCounts(NetworkManager nm)
    {
        if (!nm) return;

        var isServer = nm.IsServer || nm.IsHost;
        var isClient = nm.IsClient || nm.IsHost;

        using (new EditorGUILayout.HorizontalScope())
        {
            if (isServer)
            {
                Tag($"Server Connections: {(nm.ConnectedClientsList != null ? nm.ConnectedClientsList.Count : 0)}");
            }
            if (isClient)
            {
                Tag($"Client Connected: {nm.IsConnectedClient}");
            }
        }
    }

    private void DrawClientTable(List<ClientRow> rows)
    {
        using (new EditorGUILayout.VerticalScope("box"))
        {
            // Header
            using (new EditorGUILayout.HorizontalScope())
            {
                BoldLabel("UniqueId", 200);
                BoldLabel("ClientId", 70);
                BoldLabel("Connected", 80);
                BoldLabel("Last Seen (UTC)", 160);
            }

            _clientsScroll = EditorGUILayout.BeginScrollView(_clientsScroll, GUILayout.MinHeight(120));
            foreach (var row in rows)
            {
                using (new EditorGUILayout.HorizontalScope())
                {
                    EditorGUILayout.SelectableLabel(row.UniqueId, GUILayout.Width(200), GUILayout.Height(16));
                    EditorGUILayout.LabelField(row.ClientIdText, GUILayout.Width(70));
                    EditorGUILayout.LabelField(row.Connected ? "Yes" : "No", GUILayout.Width(80));
                    EditorGUILayout.LabelField(row.LastSeenUtc, GUILayout.Width(160));
                }
            }
            EditorGUILayout.EndScrollView();

            if (rows.Count == 0)
            {
                EditorGUILayout.HelpBox("No clients in registry yet.", MessageType.Info);
            }
        }
    }

    private void DrawActions(NetworkDiscovery nd, NetworkManager nm)
    {
        using (new EditorGUILayout.HorizontalScope())
        {
            if (GUILayout.Button("Start Connection"))
            {
                nd.StartConnection(); // uses your existing public method
                Repaint();
            }

            if (GUILayout.Button("Shutdown / Stop Discovery"))
            {
                try
                {
                    // Stop discovery socket + shutdown netcode if needed
                    _miStopDiscovery?.Invoke(nd, null);
                    if (nm && nm.IsListening) nm.Shutdown();
                }
                catch (Exception ex)
                {
                    Debug.LogException(ex);
                }
                Repaint();
            }

            if (GUILayout.Button("Ping Repaint"))
            {
                Repaint();
            }
        }
    }

    // ---------- Data extraction ----------

    private List<ClientRow> FetchClientRows(NetworkDiscovery nd)
    {
        // Primary source: private _clientRegistry (Dictionary<string, ClientInfo>)
        var rows = TryReadClientRegistryDict(nd);
        if (rows != null) return rows;

        // Fallback: editorClientRegistry (List<ClientInfo>) available in your class in-editor
        rows = TryReadEditorList(nd);
        if (rows != null) return rows;

        return new List<ClientRow>();
    }

    private List<ClientRow> TryReadClientRegistryDict(NetworkDiscovery nd)
    {
        var obj = _fiClientRegistry?.GetValue(nd);
        if (obj == null) return null;

        // Safely iterate Dictionary<string, ClientInfo> via reflection so we don't need compile-time knowledge
        var dict = obj as System.Collections.IDictionary;
        if (dict == null) return null;

        var outList = new List<ClientRow>();

        foreach (DictionaryEntry entry in dict)
        {
            var uniqueId = entry.Key as string ?? "(null)";
            var info = entry.Value;
            if (info == null)
            {
                outList.Add(new ClientRow { UniqueId = uniqueId });
                continue;
            }

            // Read known fields/properties from ClientInfo:
            var clientId     = ReadUlong(info, "CurrentClientId");
            var isConnected  = ReadBool(info,  "IsConnected");
            var ticks        = ReadLong(info,  "LastSeenTicks");
            var lastSeenUtc  = TicksToUtc(ticks);

            outList.Add(new ClientRow
            {
                UniqueId    = uniqueId,
                ClientId    = clientId,
                Connected   = isConnected,
                LastSeenUtc = lastSeenUtc
            });
        }

        // Order by connected first, then last seen desc
        return outList
            .OrderByDescending(r => r.Connected)
            .ThenByDescending(r => r.LastSeenUtc)
            .ToList();
    }

    private List<ClientRow> TryReadEditorList(NetworkDiscovery nd)
    {
        var listObj = _fiEditorClientRegistry?.GetValue(nd) as IList;
        if (listObj == null) return null;

        var rows = new List<ClientRow>();
        foreach (var info in listObj)
        {
            if (info == null)
            {
                rows.Add(new ClientRow());
                continue;
            }
            var uniqueId   = ReadString(info, "UniqueId");
            var clientId   = ReadUlong(info,  "CurrentClientId");
            var isConn     = ReadBool(info,   "IsConnected");
            var ticks      = ReadLong(info,   "LastSeenTicks");
            var lastSeen   = TicksToUtc(ticks);

            rows.Add(new ClientRow
            {
                UniqueId    = string.IsNullOrEmpty(uniqueId) ? "(unknown)" : uniqueId,
                ClientId    = clientId,
                Connected   = isConn,
                LastSeenUtc = lastSeen
            });
        }

        return rows
            .OrderByDescending(r => r.Connected)
            .ThenByDescending(r => r.LastSeenUtc)
            .ToList();
    }

    // ---------- Event wiring ----------

    private void HookRuntimeEvents()
    {
        if (_hookedEvents) return;
        _hookedEvents = true;

        NetworkDiscovery.OnClientConnection    += OnAnyChange;
        NetworkDiscovery.OnClientDisconnection += OnAnyChange;
        NetworkDiscovery.OnClientReconnection  += OnAnyChange2;
        NetworkDiscovery.OnServerDisconnection += OnAnyChange0;

        // Also tick a periodic repaint in play mode to reflect passive fields
        EditorApplication.update += PeriodicRepaint;
    }

    private void UnhookRuntimeEvents()
    {
        if (!_hookedEvents) return;
        _hookedEvents = false;

        NetworkDiscovery.OnClientConnection    -= OnAnyChange;
        NetworkDiscovery.OnClientDisconnection -= OnAnyChange;
        NetworkDiscovery.OnClientReconnection  -= OnAnyChange2;
        NetworkDiscovery.OnServerDisconnection -= OnAnyChange0;

        EditorApplication.update -= PeriodicRepaint;
    }

    private double _lastRepaint;
    private void PeriodicRepaint()
    {
        // light throttle to ~5fps in editor
        if (EditorApplication.timeSinceStartup - _lastRepaint > 0.2)
        {
            _lastRepaint = EditorApplication.timeSinceStartup;
            if (this != null) Repaint();
        }
    }

    private void OnAnyChange(ulong _, string __) => SafeRepaint();
    private void OnAnyChange(string __) => SafeRepaint();
    private void OnAnyChange2(ulong _, string __) => SafeRepaint();
    private void OnAnyChange0() => SafeRepaint();

    private void SafeRepaint()
    {
        if (this == null) return;
        // Repaint from editor thread
        EditorApplication.delayCall += Repaint;
    }

    // ---------- Helpers ----------

    private T SafeGet<T>(FieldInfo fi, object obj)
    {
        if (fi == null || obj == null) return default;
        var v = fi.GetValue(obj);
        if (v is T cast) return cast;
        return default;
    }

    private static string ReadString(object obj, string member)
    {
        if (obj == null) return null;
        var t = obj.GetType();
        var pi = t.GetProperty(member, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        if (pi != null && pi.PropertyType == typeof(string))
            return (string)pi.GetValue(obj);
        var fi = t.GetField(member, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        if (fi != null && fi.FieldType == typeof(string))
            return (string)fi.GetValue(obj);
        return null;
    }

    private static ulong ReadUlong(object obj, string member)
    {
        if (obj == null) return 0;
        var t = obj.GetType();
        var pi = t.GetProperty(member, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        if (pi != null && pi.PropertyType == typeof(ulong))
            return (ulong)pi.GetValue(obj);
        var fi = t.GetField(member, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        if (fi != null && fi.FieldType == typeof(ulong))
            return (ulong)fi.GetValue(obj);
        return 0;
        }

    private static long ReadLong(object obj, string member)
    {
        if (obj == null) return 0;
        var t = obj.GetType();
        var pi = t.GetProperty(member, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        if (pi != null && pi.PropertyType == typeof(long))
            return (long)pi.GetValue(obj);
        var fi = t.GetField(member, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        if (fi != null && fi.FieldType == typeof(long))
            return (long)fi.GetValue(obj);
        return 0;
    }

    private static bool ReadBool(object obj, string member)
    {
        if (obj == null) return false;
        var t = obj.GetType();
        var pi = t.GetProperty(member, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        if (pi != null && pi.PropertyType == typeof(bool))
            return (bool)pi.GetValue(obj);
        var fi = t.GetField(member, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        if (fi != null && fi.FieldType == typeof(bool))
            return (bool)fi.GetValue(obj);
        return false;
    }

    private static string TicksToUtc(long ticks)
    {
        if (ticks <= 0) return "—";
        try
        {
            var dt = new DateTime(ticks, DateTimeKind.Utc);
            return dt.ToString("yyyy-MM-dd HH:mm:ss");
        }
        catch { return "—"; }
    }

    private void Tag(string text)
    {
        var c = GUI.color;
        GUI.color = new Color(0.85f, 0.85f, 0.95f);
        GUILayout.Label(text, _tagStyle);
        GUI.color = c;
    }

    private void BoldLabel(string text, float width)
    {
        var s = new GUIStyle(EditorStyles.boldLabel);
        if (width > 0) GUILayout.Label(text, s, GUILayout.Width(width));
        else GUILayout.Label(text, s);
    }

    private void DrawSeparator()
    {
        var rect = EditorGUILayout.GetControlRect(false, 2);
        rect.height = 1;
        EditorGUI.DrawRect(rect, new Color(0, 0, 0, 0.2f));
    }

    // Row DTO
    private class ClientRow
    {
        public string UniqueId = "(unknown)";
        public ulong ClientId;
        public bool Connected;
        public string LastSeenUtc = "—";

        public string ClientIdText => ClientId == 0 ? "—" : ClientId.ToString();
    }
}
#endif
