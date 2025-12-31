#include <tchar.h>
#include <WinSock2.h>
#include <WS2tcpip.h>
#include <iostream>
#include <string>
#include <openssl/ssl.h>
#include <openssl/err.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")

const int RECV_SIZE = 8192;

int _tmain(int argc, TCHAR* argv[]) {
    // 0. 解决中文乱码：设置控制台输出编码为 UTF-8
    // 百度返回的数据是 UTF-8 编码，如果不设置，Windows 控制台会显示乱码
    SetConsoleOutputCP(CP_UTF8);

    // 1. 启动 Winsock (Windows Sockets)
    // 在 Windows 上进行网络编程，必须先初始化套接字库
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::wcerr << L"WSAStartup 失败" << std::endl;
        return -1;
    }

    // 2. 获取服务器的 IP 地址信息
    // 将域名 "www.baidu.com" 解析为具体的 IP 地址
    ADDRINFOW aiHints;
    ZeroMemory(&aiHints, sizeof(ADDRINFOW));
    aiHints.ai_family = AF_INET;       // 使用 IPv4
    aiHints.ai_socktype = SOCK_STREAM; // 使用 TCP 协议
    
    PADDRINFOW paiResult = NULL;
    std::wstring wstrHost = L"www.baidu.com";
    // GetAddrInfoW 会返回一个包含地址信息的链表
    if (GetAddrInfoW(wstrHost.c_str(), L"443", &aiHints, &paiResult) != 0) {
        std::wcerr << L"域名解析失败" << std::endl;
        WSACleanup();
        return -1;
    }

    // 3. 创建套接字 (Socket) 并建立 TCP 连接
    // 套接字是网络通信的端点
    SOCKET sSocket = socket(paiResult->ai_family, paiResult->ai_socktype, paiResult->ai_protocol);
    if (sSocket == INVALID_SOCKET) {
        std::wcerr << L"创建套接字失败" << std::endl;
        FreeAddrInfoW(paiResult);
        WSACleanup();
        return -1;
    }

    // 尝试连接到远程服务器
    if (connect(sSocket, paiResult->ai_addr, (int)paiResult->ai_addrlen) == SOCKET_ERROR) {
        std::wcerr << L"连接服务器失败" << std::endl;
        closesocket(sSocket);
        FreeAddrInfoW(paiResult);
        WSACleanup();
        return -1;
    }
    // 连接成功后释放地址信息链表
    FreeAddrInfoW(paiResult);

    // 4. 初始化 OpenSSL 环境 (OpenSSL 3.x 无需显式调用库初始化函数)
    // SSL_METHOD 定义了我们要使用的协议版本，TLS_client_method() 会自动协商最高版本 (如 TLS 1.3)
    const SSL_METHOD* method = TLS_client_method();
    SSL_CTX* pctxSSL = SSL_CTX_new(method);
    if (!pctxSSL) {
        std::wcerr << L"创建 SSL 上下文失败" << std::endl;
        ERR_print_errors_fp(stderr); // 打印 OpenSSL 内部错误
        closesocket(sSocket);
        WSACleanup();
        return -1;
    }

    // 5. 创建 SSL 对象并绑定 Socket
    // SSL 对象代表了一个具体的安全会话
    SSL* psslSSL = SSL_new(pctxSSL);
    if (!psslSSL) {
        std::wcerr << L"创建 SSL 对象失败" << std::endl;
        SSL_CTX_free(pctxSSL);
        closesocket(sSocket);
        WSACleanup();
        return -1;
    }
    // 将 SSL 加密层绑定到已经建立好的 TCP 套接字上
    SSL_set_fd(psslSSL, (int)sSocket);

    // 设置 SNI (Server Name Indication)，现代 HTTPS 必须
    // 告诉服务器我们要访问的具体域名，这在现代 HTTPS 中是必须的
    SSL_set_tlsext_host_name(psslSSL, "www.baidu.com");

    // 6. 建立 SSL 连接 (进行 SSL/TLS 握手)
    // 在 TCP 连接之上建立加密通道
    if (SSL_connect(psslSSL) <= 0) {
        std::wcerr << L"SSL 握手失败" << std::endl;
        ERR_print_errors_fp(stderr);
    } else {
        // 握手成功，打印当前使用的协议版本和加密算法
        std::wcout << L"SSL 连接成功！使用协议: " << SSL_get_version(psslSSL) 
                   << L" / 加密套件: " << SSL_get_cipher(psslSSL) << std::endl;

        // 7. 发送 HTTP 请求
        // 构造一个简单的 HTTP GET 请求
        std::string strWrite = 
            "GET / HTTP/1.1\r\n"
            "Host: www.baidu.com\r\n"
            "Connection: close\r\n\r\n";
        
        // 使用 SSL_write 发送加密数据
        if (SSL_write(psslSSL, strWrite.c_str(), (int)strWrite.length()) <= 0) {
            std::wcerr << L"发送数据失败" << std::endl;
        } else {
            // 8. 接收响应
            char* lpszRead = new char[RECV_SIZE];
            int iLength;
            // 循环读取，直到服务器关闭连接
            while ((iLength = SSL_read(psslSSL, lpszRead, RECV_SIZE - 1)) > 0) {
                lpszRead[iLength] = '\0';
                // 直接输出到标准输出流
                std::cout << lpszRead;
            }
            delete[] lpszRead;
        }
    }

    // 9. 清理资源
    // 按照申请的逆序进行释放
    SSL_shutdown(psslSSL); // 安全关闭 SSL 连接
    SSL_free(psslSSL);     // 释放 SSL 对象
    SSL_CTX_free(pctxSSL); // 释放 SSL 上下文
    closesocket(sSocket);  // 关闭 TCP 套接字
    WSACleanup();          // 清理 Winsock

    return 0;
}
