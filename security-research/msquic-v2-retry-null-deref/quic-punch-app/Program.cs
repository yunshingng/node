using System.Net; using System.Net.Quic; using System.Net.Security; using System.Security.Cryptography.X509Certificates; using System.Text;
internal static class Program {
 static readonly SslApplicationProtocol Alpn=new("msquic-offpath-punch");
 static async Task Main(string[] a){Console.WriteLine($"RUNTIME={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");Console.WriteLine($"QUIC_SUPPORTED={QuicListener.IsSupported}");if(a[0]=="server")await Server(a[1],a[2]);else await Client();}
 static async Task Server(string cp,string kp){
  using var cert=X509Certificate2.CreateFromPemFile(cp,kp);
  var opt=new QuicListenerOptions{ListenEndPoint=new IPEndPoint(IPAddress.Any,int.Parse(Environment.GetEnvironmentVariable("QUIC_LISTEN_PORT")??"4568")),ApplicationProtocols=new(){Alpn},ConnectionOptionsCallback=(_,_,_)=>ValueTask.FromResult(new QuicServerConnectionOptions{DefaultStreamErrorCode=0x100,DefaultCloseErrorCode=0x101,ServerAuthenticationOptions=new SslServerAuthenticationOptions{ApplicationProtocols=new(){Alpn},ServerCertificate=cert}})};
  await using var listener=await QuicListener.ListenAsync(opt);Console.WriteLine($"SERVER_LISTENING={listener.LocalEndPoint}");
  await using var conn=await listener.AcceptConnectionAsync();Console.WriteLine($"SERVER_CLIENT_REMOTE={conn.RemoteEndPoint}");
  await using var stream=await conn.AcceptInboundStreamAsync();byte[] b=new byte[4096];while(await stream.ReadAsync(b)!=0){}
  byte[] payload=new byte[1200];for(int i=0;i<180;i++){Random.Shared.NextBytes(payload);try{await stream.WriteAsync(payload);}catch(QuicException e){Console.WriteLine($"SERVER_WRITE_STOPPED={e.QuicError}");return;}await Task.Delay(100);}
  stream.CompleteWrites();Console.WriteLine("SERVER_STREAM_FINISHED");await Task.Delay(500);
 }
 static async Task Client(){
  string ip=Environment.GetEnvironmentVariable("QUIC_REMOTE_IP")??throw new Exception("QUIC_REMOTE_IP required");int port=int.Parse(Environment.GetEnvironmentVariable("QUIC_REMOTE_PORT")??"4568");int local=int.Parse(Environment.GetEnvironmentVariable("QUIC_LOCAL_PORT")??"4569");
  var opt=new QuicClientConnectionOptions{LocalEndPoint=new IPEndPoint(IPAddress.Any,local),RemoteEndPoint=new IPEndPoint(IPAddress.Parse(ip),port),DefaultStreamErrorCode=0x200,DefaultCloseErrorCode=0x201,ClientAuthenticationOptions=new SslClientAuthenticationOptions{TargetHost="msquic-punch-test",ApplicationProtocols=new(){Alpn},RemoteCertificateValidationCallback=(_,_,_,_)=>true}};
  await using var conn=await QuicConnection.ConnectAsync(opt);Console.WriteLine($"CLIENT_CONNECTED={conn.RemoteEndPoint}");Console.WriteLine($"CLIENT_LOCAL={conn.LocalEndPoint}");
  Directory.CreateDirectory("msquic-punch-results/client");File.WriteAllText("msquic-punch-results/client/client-connected.txt",DateTimeOffset.UtcNow.ToString("O"));
  await using var stream=await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);await stream.WriteAsync(Encoding.ASCII.GetBytes("established-quic-client"));stream.CompleteWrites();byte[] buf=new byte[4096];long total=0;while(true){int n=await stream.ReadAsync(buf);if(n==0)break;total+=n;}Console.WriteLine($"CLIENT_STREAM_EOF bytes={total}");await Task.Delay(300);
 }
}