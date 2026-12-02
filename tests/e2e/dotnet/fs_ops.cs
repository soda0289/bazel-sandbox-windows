// Exercises the full set of .NET file-system mutation ops through the
// write-overlay in a single --write-overlay invocation: write, read-back,
// rename, move (into a subdir), delete. Each mutation must be visible to
// subsequent ops within the same invocation (overlay read-after-write +
// enumeration splice), and none of it may touch the real execroot.
//
// This is the .NET analogue of tests/e2e/nodejs/scripts/fs_ops.js: it drives
// the same read/write/move/rename/delete sequence, but through System.IO
// (CreateFileW / MoveFileEx / DeleteFile / FindFirstFile under the hood) so the
// overlay is validated against the .NET runtime's OS-API patterns.
//
// Run as: fs_ops.exe <execroot>
// Emits a space-separated set of markers the test asserts on:
//   READ=<content>            content read back after write
//   AFTERRENAME=<entries>     dir listing after renaming a.txt -> b.txt
//   AFTERDELETE=<entries>     dir listing after creating+deleting c.txt
//   MOVED=<content>           content read back after moving b.txt into sub/
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

internal static class Program {
    private static string ListDir(string dir) {
        return string.Join(
            ",",
            Directory.GetFileSystemEntries(dir)
                .Select(Path.GetFileName)
                .OrderBy(name => name, StringComparer.Ordinal));
    }

    private static string ProbeTcpLoopback(IPAddress bindAddr, bool dualMode, string connectHost) {
        TcpListener listener = null;
        try {
            listener = new TcpListener(bindAddr, 0);
            if (dualMode) {
                listener.Server.DualMode = true;
            }
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Task<string> serverTask = Task.Run(() => {
                using (TcpClient srv = listener.AcceptTcpClient())
                using (NetworkStream ns = srv.GetStream()) {
                    byte[] payload = Encoding.ASCII.GetBytes("PONG");
                    ns.Write(payload, 0, payload.Length);
                    return "OK";
                }
            });
            using (Socket client = new Socket(SocketType.Stream, ProtocolType.Tcp)) {
                // ConnectAsync exercises Winsock ConnectEx + automatic wildcard local bind!
                client.ConnectAsync(connectHost, port).GetAwaiter().GetResult();
                using (NetworkStream ns = new NetworkStream(client, ownsSocket: false)) {
                    byte[] buf = new byte[16];
                    int n = ns.Read(buf, 0, buf.Length);
                    serverTask.Wait(2000);
                    return Encoding.ASCII.GetString(buf, 0, n);
                }
            }
        } catch (SocketException ex) {
            return "ERR:" + ex.SocketErrorCode;
        } finally {
            if (listener != null) {
                try { listener.Stop(); } catch { }
            }
        }
    }

    private static string ProbeExternalDenied() {
        try {
            using (Socket sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)) {
                IAsyncResult ar = sock.BeginConnect(IPAddress.Parse("1.1.1.1"), 80, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(1500)) {
                    return "TIMEOUT";
                }
                sock.EndConnect(ar);
                return "CONNECTED";
            }
        } catch (SocketException ex) {
            return "ERR:" + ex.SocketErrorCode;
        }
    }

    private static int Main(string[] args) {
        if (args.Length < 1) {
            Console.Error.WriteLine("usage: fs_ops.exe <execroot>");
            return 2;
        }
        string ws = args[0];
        if (args.Length >= 2 && args[1] == "truncate") {
            string target = Path.Combine(ws, "real_trunc.txt");
            using (FileStream fs = File.Open(target, FileMode.Truncate, FileAccess.Write)) {
                // Intentionally write 0 bytes: exercises TRUNCATE_EXISTING on a real lower file.
            }
            string afterTrunc = File.ReadAllText(target);
            using (FileStream fs = File.Open(target, FileMode.Append, FileAccess.Write))
            using (StreamWriter sw = new StreamWriter(fs)) {
                sw.Write("NEW");
            }
            string afterAppend = File.ReadAllText(target);
            Console.Write("TRUNC_LEN=" + afterTrunc.Length + " AFTER_APPEND=" + afterAppend + " LIST=" + ListDir(ws));
            return 0;
        }
        if (args.Length >= 2 && args[1] == "replace") {
            string staging = Path.Combine(ws, "staging_new.txt");
            string target = Path.Combine(ws, "real_replace.txt");
            string backup = Path.Combine(ws, "real_replace.bak");
            File.WriteAllText(staging, "REPLACED-PAYLOAD");
            File.Replace(staging, target, backup);
            Console.Write(
                "TARGET=" + File.ReadAllText(target) +
                " BACKUP=" + File.ReadAllText(backup) +
                " STAGING=" + File.Exists(staging) +
                " LIST=" + ListDir(ws));
            return 0;
        }
        if (args.Length >= 2 && args[1] == "network") {
            string loopDual4 = ProbeTcpLoopback(IPAddress.IPv6Any, true, "127.0.0.1");
            string loopDual6 = ProbeTcpLoopback(IPAddress.IPv6Any, true, "::1");
            string loopHost = ProbeTcpLoopback(IPAddress.Loopback, false, "localhost");
            string ext = ProbeExternalDenied();
            Console.Write(
                "LOOP4=" + loopDual4 +
                " LOOP6=" + loopDual6 +
                " LOCALHOST=" + loopHost +
                " EXT=" + ext);
            return 0;
        }
        string d = Path.Combine(ws, "wd");
        Directory.CreateDirectory(d);

        // write + read-back
        string a = Path.Combine(d, "a.txt");
        File.WriteAllText(a, "OVNET");
        string read = File.ReadAllText(a);

        // rename a.txt -> b.txt (same dir); the listing must show b.txt, not a.txt
        string b = Path.Combine(d, "b.txt");
        File.Move(a, b);
        string afterRename = ListDir(d);

        // create then delete c.txt; the listing must no longer contain c.txt
        string c = Path.Combine(d, "c.txt");
        File.WriteAllText(c, "TMP");
        File.Delete(c);
        string afterDelete = ListDir(d);

        // move b.txt into a freshly created subdirectory, then read it back there
        string sub = Path.Combine(d, "sub");
        Directory.CreateDirectory(sub);
        string moved = Path.Combine(sub, "b.txt");
        File.Move(b, moved);
        string movedContent = File.ReadAllText(moved);

        Console.Write(
            "READ=" + read +
            " AFTERRENAME=" + afterRename +
            " AFTERDELETE=" + afterDelete +
            " MOVED=" + movedContent);
        return 0;
    }
}
