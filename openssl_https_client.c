#include <stdio.h>
#include <tchar.h>
#include <WinSock2.h>
#include <WS2tcpip.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")

#define RECV_SIZE 8192

int _tmain(int argc, TCHAR* argv[]) {
    // 0. 解决中文乱码：设置控制台输出编码为 UTF-8
    // 因为百度返回的数据是 UTF-8 编码，如果不设置，控制台会显示乱码
    SetConsoleOutputCP(CP_UTF8);

    // 1. 启动 Winsock (Windows Sockets)
    // 在 Windows 上进行网络编程，必须先调用 WSAStartup 来初始化套接字库
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        fwprintf(stderr, L"WSAStartup 失败\n");
        return -1;
    }

    // 2. 获取服务器的 IP 地址信息
    // 我们只知道域名 "www.baidu.com"，需要通过 DNS 解析出它的 IP 地址
    ADDRINFOW aiHints;
    ZeroMemory(&aiHints, sizeof(ADDRINFOW));
    aiHints.ai_family = AF_INET;       // 使用 IPv4 地址
    aiHints.ai_socktype = SOCK_STREAM; // 使用面向连接的流式套接字 (TCP)
    
    PADDRINFOW paiResult = NULL;
    const wchar_t* wstrHost = L"www.baidu.com";
    // GetAddrInfoW 会根据域名和端口号（443 是 HTTPS 的默认端口）返回地址信息列表
    if (GetAddrInfoW(wstrHost, L"443", &aiHints, &paiResult) != 0) {
        fwprintf(stderr, L"域名解析失败 (GetAddrInfo failed)\n");
        WSACleanup();
        return -1;
    }

    // 3. 创建套接字 (Socket) 并建立 TCP 连接
    // 套接字就像是网络通信的“插座”
    SOCKET sSocket = socket(paiResult->ai_family, paiResult->ai_socktype, paiResult->ai_protocol);
    if (sSocket == INVALID_SOCKET) {
        fwprintf(stderr, L"创建套接字失败\n");
        FreeAddrInfoW(paiResult);
        WSACleanup();
        return -1;
    }

    // 尝试与服务器建立三次握手连接
    if (connect(sSocket, paiResult->ai_addr, (int)paiResult->ai_addrlen) == SOCKET_ERROR) {
        fwprintf(stderr, L"连接服务器失败\n");
        closesocket(sSocket);
        FreeAddrInfoW(paiResult);
        WSACleanup();
        return -1;
    }
    // 连接成功后，不再需要地址信息列表，释放它
    FreeAddrInfoW(paiResult);

    // 4. 初始化 OpenSSL 环境
    // 在 OpenSSL 3.x 中，库会自动初始化，我们只需要创建 SSL 上下文 (CTX)
    // SSL_METHOD 定义了我们要使用的协议版本，TLS_client_method() 会自动协商最高版本
    const SSL_METHOD* method = TLS_client_method();
    SSL_CTX* pctxSSL = SSL_CTX_new(method);
    if (!pctxSSL) {
        fwprintf(stderr, L"创建 SSL 上下文失败\n");
        ERR_print_errors_fp(stderr); // 打印 OpenSSL 内部的错误堆栈
        closesocket(sSocket);
        WSACleanup();
        return -1;
    }

    // 5. 创建 SSL 对象并绑定到 Socket
    // SSL 对象代表了一个具体的安全连接
    SSL* psslSSL = SSL_new(pctxSSL);
    if (!psslSSL) {
        fwprintf(stderr, L"创建 SSL 对象失败\n");
        SSL_CTX_free(pctxSSL);
        closesocket(sSocket);
        WSACleanup();
        return -1;
    }
    // 将 SSL 加密层“套”在已经建立好的 TCP 套接字上
    SSL_set_fd(psslSSL, (int)sSocket);

    // 设置 SNI (Server Name Indication)
    // 现代服务器通常一个 IP 对应多个网站，必须告诉服务器我们要访问哪个域名
    SSL_set_tlsext_host_name(psslSSL, "www.baidu.com");

    // 6. 进行 SSL/TLS 握手
    // 在 TCP 连接的基础上，进行身份验证和加密密钥协商
    if (SSL_connect(psslSSL) <= 0) {
        fwprintf(stderr, L"SSL 握手失败\n");
        ERR_print_errors_fp(stderr);
    } else {
        // 握手成功，打印当前使用的协议版本和加密算法
        wprintf(L"SSL 连接成功！使用协议: %hs / 加密套件: %hs\n", 
                SSL_get_version(psslSSL), 
                SSL_get_cipher(psslSSL));

        // 7. 发送 HTTP 请求
        // 这是一个最简单的 HTTP GET 请求报文
        const char* strWrite = 
            "GET / HTTP/1.1\r\n"
            "Host: www.baidu.com\r\n"
            "Connection: close\r\n\r\n";
        
        // 使用 SSL_write 代替普通的 send，数据会被加密后再发送
        if (SSL_write(psslSSL, strWrite, (int)strlen(strWrite)) <= 0) {
            fwprintf(stderr, L"发送数据失败\n");
        } else {
            // 8. 接收服务器返回的响应数据
            char* lpszRead = (char*)malloc(RECV_SIZE);
            if (lpszRead) {
                int iLength;
                // 循环读取，直到服务器关闭连接 (SSL_read 返回 0)
                while ((iLength = SSL_read(psslSSL, lpszRead, RECV_SIZE - 1)) > 0) {
                    lpszRead[iLength] = '\0'; // 确保字符串以空字符结尾
                    printf("%s", lpszRead);   // 打印接收到的网页内容
                }
                free(lpszRead);
            }
        }
    }

    // 9. 善后工作：关闭连接并释放资源
    // 良好的编程习惯是“谁申请，谁释放”
    SSL_shutdown(psslSSL); // 通知服务器我们要关闭加密连接了
    SSL_free(psslSSL);     // 释放 SSL 对象
    SSL_CTX_free(pctxSSL); // 释放 SSL 上下文
    closesocket(sSocket);  // 关闭底层的 TCP 套接字
    WSACleanup();          // 清理 Winsock 库

    return 0;
}
