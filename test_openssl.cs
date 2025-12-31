using System;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Text;
using System.IO;

class OpenSSLTest
{
    static async System.Threading.Tasks.Task Main(string[] args)
    {
        // 0. 解决中文乱码：C# 默认处理字符串较好，但输出到控制台时确保编码正确
        Console.OutputEncoding = Encoding.UTF8;

        string host = "www.baidu.com";
        int port = 443;

        try
        {
            // 1 & 3. 创建 TCP 客户端并连接 (相当于 C 语言中的 socket + connect)
            // C# 的 TcpClient 内部自动处理了 Winsock 的初始化和地址解析 (DNS)
            using (TcpClient client = new TcpClient())
            {
                Console.WriteLine($"正在连接到 {host}...");
                await client.ConnectAsync(host, port);
                Console.WriteLine("TCP 连接成功！");

                // 4 & 5. 创建 SSL 流 (相当于 OpenSSL 中的 SSL_new + SSL_set_fd)
                // SslStream 是 C# 中用于处理 SSL/TLS 加密层的类
                using (SslStream sslStream = new SslStream(
                    client.GetStream(), 
                    false, 
                    new RemoteCertificateValidationCallback((sender, certificate, chain, sslPolicyErrors) => true) // 简化版：接受所有证书
                ))
                {
                    // 6. 进行 SSL/TLS 握手 (相当于 OpenSSL 中的 SSL_connect)
                    // 它会自动协商最高版本的协议 (如 TLS 1.2 或 1.3)
                    Console.WriteLine("正在进行 SSL 握手...");
                    await sslStream.AuthenticateAsClientAsync(host);
                    
                    Console.WriteLine($"SSL 连接成功！");
                    Console.WriteLine($"加密协议: {sslStream.SslProtocol}");
                    Console.WriteLine($"加密算法: {sslStream.CipherAlgorithm}");

                    // 7. 发送 HTTP 请求 (相当于 OpenSSL 中的 SSL_write)
                    string httpRequest = 
                        "GET / HTTP/1.1\r\n" +
                        $"Host: {host}\r\n" +
                        "Connection: close\r\n\r\n";
                    
                    byte[] requestBytes = Encoding.UTF8.GetBytes(httpRequest);
                    await sslStream.WriteAsync(requestBytes, 0, requestBytes.Length);
                    await sslStream.FlushAsync();

                    // 8. 接收响应数据 (相当于 OpenSSL 中的 SSL_read)
                    Console.WriteLine("\n--- 收到响应内容 ---");
                    using (StreamReader reader = new StreamReader(sslStream, Encoding.UTF8))
                    {
                        string line;
                        while ((line = await reader.ReadLineAsync()) != null)
                        {
                            Console.WriteLine(line);
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"发生错误: {ex.Message}");
        }

        // 9. 善后工作：C# 的 'using' 语句会自动调用 Dispose() 来释放资源 (相当于 SSL_free + closesocket)
        Console.WriteLine("\n连接已关闭，资源已释放。");
    }
}
