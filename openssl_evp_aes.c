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

// 1. AES-CBC 模式 (Cipher Block Chaining - 密码分组链接)
// 特点：每个明文块在加密前先与前一个密文块进行异或。需要 IV 来初始化第一个块。
// 优点：相同的明文块加密后会得到不同的密文块。
// 缺点：无法并行加密，且不提供完整性校验（容易受到密文篡改攻击）。
void test_aes_cbc() {
    printf("\n--- 测试 AES-256-CBC (分组加密) ---\n");
    
    // EVP_CIPHER_CTX 是加密操作的上下文对象，存储了算法状态、密钥等信息
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    
    // AES-256 需要 32 字节 (256位) 的密钥
    unsigned char key[32] = "01234567890123456789012345678901";
    // CBC 模式需要 16 字节 (128位) 的初始化向量 (IV)
    unsigned char iv[16]  = "initial_vector_1";
    
    unsigned char *plaintext = (unsigned char *)"AES-CBC requires an IV and uses padding.";
    unsigned char ciphertext[128];
    unsigned char decrypted[128];
    int len, ciphertext_len, decrypted_len;

    /* --- 加密过程 --- */
    // 初始化加密操作：指定算法 (AES-256-CBC)、密钥和 IV
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
    
    // 循环调用 Update 来处理数据（适用于大文件分块处理）
    EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)strlen((char*)plaintext));
    ciphertext_len = len;
    
    // Final 会处理最后一个分组的填充 (Padding)
    // OpenSSL 默认使用 PKCS7 填充，确保数据长度是 16 字节的倍数
    EVP_EncryptFinal_ex(ctx, ciphertext + len, &len);
    ciphertext_len += len;

    print_hex("密文 (Hex)", ciphertext, ciphertext_len);
    print_binary("密文 (Binary)", ciphertext, ciphertext_len);

    /* --- 解密过程 --- */
    // 初始化解密操作：必须使用与加密相同的算法、密钥和 IV
    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
    
    EVP_DecryptUpdate(ctx, decrypted, &len, ciphertext, ciphertext_len);
    decrypted_len = len;
    
    // Final 会验证并去除填充。如果填充不正确，此函数会返回失败。
    if (EVP_DecryptFinal_ex(ctx, decrypted + len, &len) > 0) {
        decrypted_len += len;
        decrypted[decrypted_len] = '\0';
        printf("解密后明文: %s\n", decrypted);
    } else {
        printf("解密失败：填充错误或密钥不匹配。\n");
    }

    EVP_CIPHER_CTX_free(ctx);
}

// 2. AES-GCM 模式 (Galois/Counter Mode - 伽罗瓦/计数器模式)
// 特点：属于 AEAD (Authenticated Encryption with Associated Data) 认证加密。
// 优点：同时提供保密性（加密）和完整性（认证）。性能高，支持并行计算。
// 它是目前 TLS 1.3 和现代安全协议的首选模式。
void test_aes_gcm() {
    printf("\n--- 测试 AES-256-GCM (认证加密) ---\n");
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    
    unsigned char key[32] = "01234567890123456789012345678901";
    // GCM 模式推荐使用 12 字节 (96位) 的 IV (Nonce)
    unsigned char iv[12]  = "unique_nonce"; 
    
    unsigned char *plaintext = (unsigned char *)"GCM provides both confidentiality and integrity.";
    unsigned char ciphertext[128];
    unsigned char decrypted[128];
    unsigned char tag[16]; // 认证标签 (Tag)，用于验证数据是否被篡改
    int len, ciphertext_len, decrypted_len;

    /* --- 加密过程 --- */
    // 1. 初始化上下文
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL);
    // 2. 设置 IV 长度（GCM 默认是 12，如果不同则需显式设置）
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof(iv), NULL);
    // 3. 设置密钥和 IV
    EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv);
    
    // 4. 加密数据
    EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)strlen((char*)plaintext));
    ciphertext_len = len;
    
    // 5. 完成加密。GCM 模式下 Final 不会产生额外的密文输出（因为它不使用传统填充）
    EVP_EncryptFinal_ex(ctx, ciphertext + len, &len);
    ciphertext_len += len;
    
    // 6. 获取生成的认证标签 (Tag)。必须在 EncryptFinal 之后调用。
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);

    print_hex("密文 (Hex)", ciphertext, ciphertext_len);
    print_binary("密文 (Binary)", ciphertext, ciphertext_len);
    print_hex("认证标签 (Tag)", tag, 16);

    /* --- 解密过程 --- */
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof(iv), NULL);
    EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv);
    
    EVP_DecryptUpdate(ctx, decrypted, &len, ciphertext, ciphertext_len);
    decrypted_len = len;

    // 重要：在调用 DecryptFinal 之前，必须设置预期的认证标签
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag);

    // Final 会计算密文的标签并与设置的标签进行比对
    // 如果返回 > 0，说明数据完整且未被篡改
    if (EVP_DecryptFinal_ex(ctx, decrypted + len, &len) > 0) {
        decrypted_len += len;
        decrypted[decrypted_len] = '\0';
        printf("解密后明文: %s (完整性验证通过!)\n", decrypted);
    } else {
        // 如果密文被改动过，或者标签不对，这里会报错
        printf("解密失败：完整性校验失败（数据可能已被篡改）。\n");
    }

    EVP_CIPHER_CTX_free(ctx);
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    printf("OpenSSL AES EVP 演示程序\n");
    printf("========================\n");

    test_aes_cbc();
    test_aes_gcm();

    return 0;
}
