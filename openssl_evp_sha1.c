#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <openssl/evp.h>
#include <openssl/err.h>

// 打印字节数组为十六进制格式
void print_hex(const char *label, const unsigned char *data, int len) {
    printf("%-15s: ", label);
    for (int i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

/**
 * 实验 6.3: OpenSSL 消息摘要 (SHA-1)
 * 
 * 目的：利用 OpenSSL 中的散列函数将任意长度的消息压缩成固定长度的消息摘要。
 * 原理：使用 EVP 接口调用 SHA-1 算法。
 */
void test_sha1_digest() {
    printf("\n--- 测试 SHA-1 消息摘要 ---\n");

    // 1. 创建摘要上下文
    // EVP_MD_CTX 是摘要操作的上下文对象
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (mdctx == NULL) {
        fprintf(stderr, "EVP_MD_CTX_new 失败\n");
        return;
    }

    const char *message = "Hello, OpenSSL Message Digest!";
    unsigned char md_value[EVP_MAX_MD_SIZE];
    unsigned int md_len;

    // 2. 初始化摘要操作，指定使用 SHA-1 算法
    // EVP_sha1() 返回 SHA-1 的 EVP_MD 结构
    if (1 != EVP_DigestInit_ex(mdctx, EVP_sha1(), NULL)) {
        fprintf(stderr, "EVP_DigestInit_ex 失败\n");
        EVP_MD_CTX_free(mdctx);
        return;
    }

    // 3. 更新摘要内容
    // 可以多次调用 EVP_DigestUpdate 来处理大文件或流数据
    if (1 != EVP_DigestUpdate(mdctx, message, strlen(message))) {
        fprintf(stderr, "EVP_DigestUpdate 失败\n");
        EVP_MD_CTX_free(mdctx);
        return;
    }

    // 4. 结束摘要操作，获取最终结果
    if (1 != EVP_DigestFinal_ex(mdctx, md_value, &md_len)) {
        fprintf(stderr, "EVP_DigestFinal_ex 失败\n");
        EVP_MD_CTX_free(mdctx);
        return;
    }

    // 5. 释放上下文
    EVP_MD_CTX_free(mdctx);

    // 输出结果
    printf("原始消息       : %s\n", message);
    print_hex("SHA-1 摘要值   ", md_value, md_len);
    printf("摘要长度       : %d 字节 (%d 位)\n", md_len, md_len * 8);
}

int main() {
    // 设置控制台输出编码为 UTF-8，防止中文乱码
    SetConsoleOutputCP(CP_UTF8);

    test_sha1_digest();

    return 0;
}
