#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <openssl/evp.h>
#include <openssl/err.h>

// 打印字节数组为十六进制格式 (带 0x 前缀)
void print_hex(const char *label, const unsigned char *data, int len) {
    printf("%-15s: ", label);
    for (int i = 0; i < len; i++) {
        printf("0x%02x", data[i]);
        if (i < len - 1) printf(" ");
    }
    printf("\n");
}

// 打印字节数组为二进制格式 (带 0b 前缀)
void print_binary(const char *label, const unsigned char *data, int len) {
    printf("%-15s: ", label);
    for (int i = 0; i < len; i++) {
        printf("0b");
        for (int j = 7; j >= 0; j--) {
            printf("%d", (data[i] >> j) & 1);
        }
        if (i < len - 1) printf(" ");
    }
    printf("\n");
}

// 使用 EVP 接口进行加密和解密的通用函数
// EVP (Envelope) 接口是 OpenSSL 的高级 API，它抽象了具体的加密算法
// 使得开发者可以用同一套代码测试 AES、DES、SM4 等不同的对称加密算法
int test_encrypt_decrypt(const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv, const unsigned char *plaintext, int plaintext_len) {
    EVP_CIPHER_CTX *ctx;
    unsigned char ciphertext[1024];
    unsigned char decryptedtext[1024];
    int len;
    int ciphertext_len;
    int decryptedtext_len;

    printf("\n--- 测试算法: %s ---\n", EVP_CIPHER_name(cipher));

    /* 1. 加密过程 (Encryption) */
    // 创建加密上下文
    if (!(ctx = EVP_CIPHER_CTX_new())) {
        ERR_print_errors_fp(stderr);
        return 0;
    }

    // 初始化加密操作
    // 参数：上下文, 算法对象, 引擎(NULL), 密钥, IV
    if (1 != EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv)) {
        ERR_print_errors_fp(stderr);
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }

    // 提供要加密的消息 (Update 可以调用多次)
    if (1 != EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len)) {
        ERR_print_errors_fp(stderr);
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }
    ciphertext_len = len;

    // 完成加密操作
    // 处理最后一个分组的填充 (Padding)，并将结果写入缓冲区
    if (1 != EVP_EncryptFinal_ex(ctx, ciphertext + len, &len)) {
        ERR_print_errors_fp(stderr);
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }
    ciphertext_len += len;

    print_hex("加密后 (Hex)", ciphertext, ciphertext_len);
    print_binary("加密后 (Bin)", ciphertext, ciphertext_len);

    /* 2. 解密过程 (Decryption) */
    // 初始化解密操作 (使用相同的算法、密钥和 IV)
    if (1 != EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv)) {
        ERR_print_errors_fp(stderr);
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }

    // 提供要解密的消息
    if (1 != EVP_DecryptUpdate(ctx, decryptedtext, &len, ciphertext, ciphertext_len)) {
        ERR_print_errors_fp(stderr);
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }
    decryptedtext_len = len;

    // 完成解密操作
    // 验证并去除填充。如果密文被篡改或密钥错误，此步骤会失败。
    if (1 != EVP_DecryptFinal_ex(ctx, decryptedtext + len, &len)) {
        printf("解密失败：可能是密钥错误或数据被篡改。\n");
        ERR_print_errors_fp(stderr);
        EVP_CIPHER_CTX_free(ctx);
        return 0;
    }
    decryptedtext_len += len;

    decryptedtext[decryptedtext_len] = '\0'; // 添加字符串结束符以便打印
    printf("解密后内容: %s\n", decryptedtext);

    // 释放上下文资源
    EVP_CIPHER_CTX_free(ctx);
    return 1;
}

int main() {
    // 设置控制台输出编码为 UTF-8，防止中文乱码
    SetConsoleOutputCP(CP_UTF8);

    // 初始化 OpenSSL 错误字符串
    ERR_load_crypto_strings();
    OpenSSL_add_all_algorithms();

    unsigned char *plaintext = (unsigned char *)"Hello, OpenSSL EVP Encryption Test!";
    int plaintext_len = (int)strlen((char *)plaintext);

    // 准备 256 位密钥和 128 位 IV (初始化向量)
    // 注意：实际应用中应使用随机生成的密钥和 IV
    unsigned char key[32] = "01234567890123456789012345678901";
    unsigned char iv[16]  = "0123456789012345";

    printf("原始明文: %s\n", plaintext);

    // 测试 AES-256-CBC
    test_encrypt_decrypt(EVP_aes_256_cbc(), key, iv, plaintext, plaintext_len);

    // 测试 AES-128-ECB (ECB 模式不需要 IV)
    test_encrypt_decrypt(EVP_aes_128_ecb(), key, NULL, plaintext, plaintext_len);

    // 测试 SM4-CBC (如果 OpenSSL 支持)
    const EVP_CIPHER *sm4 = EVP_get_cipherbyname("SM4-CBC");
    if (sm4) {
        test_encrypt_decrypt(sm4, key, iv, plaintext, plaintext_len);
    } else {
        printf("\n当前 OpenSSL 版本不支持 SM4 算法。\n");
    }

    // 清理
    EVP_cleanup();
    ERR_free_strings();

    return 0;
}
