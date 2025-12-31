#include <stdio.h>
#include <string.h>
#include <windows.h>

// Windows平台需要applink来正确处理OpenSSL的文件I/O操作
#if defined(_WIN32) || defined(_WIN64)
#include <openssl/applink.c>
#endif

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/err.h>

// 打印字节数组为十六进制格式
void print_hex(const char *label, const unsigned char *data, int len) {
    printf("%-20s: ", label);
    for (int i = 0; i < len; i++) {
        printf("%02x", data[i]);
        if (i < len - 1 && (i + 1) % 32 == 0) printf("\n%-20s  ", "");
    }
    printf("\n");
}

// 打印OpenSSL错误信息
void print_openssl_error() {
    unsigned long err;
    while ((err = ERR_get_error()) != 0) {
        char err_msg[256];
        ERR_error_string_n(err, err_msg, sizeof(err_msg));
        printf("OpenSSL错误: %s\n", err_msg);
    }
}

// 生成RSA密钥对 (使用EVP接口)
// bits: 密钥长度，推荐2048或4096位
EVP_PKEY* generate_rsa_keypair(int bits) {
    printf("\n--- 生成 %d 位 RSA 密钥对 ---\n", bits);
    
    // 创建密钥生成上下文
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!ctx) {
        printf("创建密钥生成上下文失败\n");
        return NULL;
    }

    // 初始化密钥生成操作
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        printf("初始化密钥生成失败\n");
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }

    // 设置RSA密钥长度
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
        printf("设置密钥长度失败\n");
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }

    // 生成密钥对
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        printf("生成密钥对失败\n");
        print_openssl_error();
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }

    printf("RSA密钥对生成成功！\n");
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

// 保存密钥到文件
void save_keys_to_file(EVP_PKEY *pkey, const char *pubkey_file, const char *privkey_file) {
    // 保存公钥
    FILE *pub_fp = fopen(pubkey_file, "wb");
    if (pub_fp) {
        if (PEM_write_PUBKEY(pub_fp, pkey) != 1) {
            printf("写入公钥失败\n");
            print_openssl_error();
        } else {
            fflush(pub_fp);  // 强制刷新缓冲区到磁盘
            printf("公钥已保存到: %s\n", pubkey_file);
        }
        fclose(pub_fp);
    } else {
        printf("无法创建公钥文件: %s\n", pubkey_file);
    }

    // 保存私钥 (无密码保护)
    FILE *priv_fp = fopen(privkey_file, "wb");
    if (priv_fp) {
        if (PEM_write_PrivateKey(priv_fp, pkey, NULL, NULL, 0, NULL, NULL) != 1) {
            printf("写入私钥失败\n");
            print_openssl_error();
        } else {
            fflush(priv_fp);  // 强制刷新缓冲区到磁盘
            printf("私钥已保存到: %s\n", privkey_file);
        }
        fclose(priv_fp);
    } else {
        printf("无法创建私钥文件: %s\n", privkey_file);
    }
}

// 从文件加载公钥
EVP_PKEY* load_public_key(const char *filename) {
    FILE *fp = fopen(filename, "rb");
    if (!fp) {
        printf("无法打开公钥文件: %s\n", filename);
        return NULL;
    }

    EVP_PKEY *pkey = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
    fclose(fp);

    if (!pkey) {
        printf("读取公钥失败\n");
        print_openssl_error();
    }
    return pkey;
}

// 从文件加载私钥
EVP_PKEY* load_private_key(const char *filename) {
    FILE *fp = fopen(filename, "rb");
    if (!fp) {
        printf("无法打开私钥文件: %s\n", filename);
        return NULL;
    }

    EVP_PKEY *pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);

    if (!pkey) {
        printf("读取私钥失败\n");
        print_openssl_error();
    }
    return pkey;
}

// RSA公钥加密 (使用EVP接口)
// padding: 填充模式
//   - RSA_PKCS1_OAEP_PADDING: OAEP填充 (推荐，更安全)
//   - RSA_PKCS1_PADDING: PKCS#1 v1.5 填充 (传统模式)
int rsa_encrypt(EVP_PKEY *pkey, const unsigned char *plaintext, size_t plaintext_len,
                unsigned char *ciphertext, int padding) {
    // 创建加密上下文
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) {
        printf("创建加密上下文失败\n");
        return -1;
    }

    // 初始化加密操作
    if (EVP_PKEY_encrypt_init(ctx) <= 0) {
        printf("初始化加密操作失败\n");
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    // 设置填充模式
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, padding) <= 0) {
        printf("设置填充模式失败\n");
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    // 第一次调用：获取密文长度
    size_t ciphertext_len;
    if (EVP_PKEY_encrypt(ctx, NULL, &ciphertext_len, plaintext, plaintext_len) <= 0) {
        printf("获取密文长度失败\n");
        print_openssl_error();
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    // 第二次调用：执行实际加密
    if (EVP_PKEY_encrypt(ctx, ciphertext, &ciphertext_len, plaintext, plaintext_len) <= 0) {
        printf("加密失败\n");
        print_openssl_error();
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    EVP_PKEY_CTX_free(ctx);
    return (int)ciphertext_len;
}

// RSA私钥解密 (使用EVP接口)
int rsa_decrypt(EVP_PKEY *pkey, const unsigned char *ciphertext, size_t ciphertext_len,
                unsigned char *plaintext, int padding) {
    // 创建解密上下文
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) {
        printf("创建解密上下文失败\n");
        return -1;
    }

    // 初始化解密操作
    if (EVP_PKEY_decrypt_init(ctx) <= 0) {
        printf("初始化解密操作失败\n");
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    // 设置填充模式（必须与加密时一致）
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, padding) <= 0) {
        printf("设置填充模式失败\n");
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    // 第一次调用：获取明文长度
    size_t plaintext_len;
    if (EVP_PKEY_decrypt(ctx, NULL, &plaintext_len, ciphertext, ciphertext_len) <= 0) {
        printf("获取明文长度失败\n");
        print_openssl_error();
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    // 第二次调用：执行实际解密
    if (EVP_PKEY_decrypt(ctx, plaintext, &plaintext_len, ciphertext, ciphertext_len) <= 0) {
        printf("解密失败\n");
        print_openssl_error();
        EVP_PKEY_CTX_free(ctx);
        return -1;
    }

    EVP_PKEY_CTX_free(ctx);
    return (int)plaintext_len;
}

// 测试RSA加解密 (OAEP填充模式)
void test_rsa_oaep(EVP_PKEY *pkey) {
    printf("\n=== 测试 RSA-OAEP 加密模式 ===\n");
    printf("说明: OAEP (Optimal Asymmetric Encryption Padding) 是当前推荐的RSA填充方式\n");
    printf("      提供了更好的安全性，能抵御选择密文攻击 (CCA)\n\n");

    const unsigned char *plaintext = (unsigned char *)"Hello RSA with OAEP padding!";
    size_t plaintext_len = strlen((char *)plaintext);
    
    unsigned char ciphertext[512];
    unsigned char decrypted[512];

    printf("原始明文: %s\n", plaintext);
    printf("明文长度: %zu 字节\n", plaintext_len);

    // 加密
    int ciphertext_len = rsa_encrypt(pkey, plaintext, plaintext_len, 
                                     ciphertext, RSA_PKCS1_OAEP_PADDING);
    if (ciphertext_len < 0) {
        printf("加密失败！\n");
        return;
    }

    printf("密文长度: %d 字节\n", ciphertext_len);
    print_hex("密文 (Hex)", ciphertext, ciphertext_len);

    // 解密
    int decrypted_len = rsa_decrypt(pkey, ciphertext, ciphertext_len, 
                                    decrypted, RSA_PKCS1_OAEP_PADDING);
    if (decrypted_len < 0) {
        printf("解密失败！\n");
        return;
    }

    decrypted[decrypted_len] = '\0';
    printf("解密后明文: %s\n", decrypted);
    printf("解密长度: %d 字节\n", decrypted_len);

    // 验证
    if (memcmp(plaintext, decrypted, plaintext_len) == 0) {
        printf("✓ 加解密验证成功！\n");
    } else {
        printf("✗ 加解密验证失败！\n");
    }
}

// 测试RSA加解密 (PKCS#1 v1.5填充模式)
void test_rsa_pkcs1(EVP_PKEY *pkey) {
    printf("\n=== 测试 RSA-PKCS1 加密模式 ===\n");
    printf("说明: PKCS#1 v1.5 是传统的RSA填充方式\n");
    printf("      虽然广泛使用，但存在已知的安全弱点，推荐使用OAEP\n\n");

    const unsigned char *plaintext = (unsigned char *)"RSA PKCS#1 v1.5 padding test";
    size_t plaintext_len = strlen((char *)plaintext);
    
    unsigned char ciphertext[512];
    unsigned char decrypted[512];

    printf("原始明文: %s\n", plaintext);
    printf("明文长度: %zu 字节\n", plaintext_len);

    // 加密
    int ciphertext_len = rsa_encrypt(pkey, plaintext, plaintext_len, 
                                     ciphertext, RSA_PKCS1_PADDING);
    if (ciphertext_len < 0) {
        printf("加密失败！\n");
        return;
    }

    printf("密文长度: %d 字节\n", ciphertext_len);
    print_hex("密文 (Hex)", ciphertext, ciphertext_len);

    // 解密
    int decrypted_len = rsa_decrypt(pkey, ciphertext, ciphertext_len, 
                                    decrypted, RSA_PKCS1_PADDING);
    if (decrypted_len < 0) {
        printf("解密失败！\n");
        return;
    }

    decrypted[decrypted_len] = '\0';
    printf("解密后明文: %s\n", decrypted);
    printf("解密长度: %d 字节\n", decrypted_len);

    // 验证
    if (memcmp(plaintext, decrypted, plaintext_len) == 0) {
        printf("✓ 加解密验证成功！\n");
    } else {
        printf("✗ 加解密验证失败！\n");
    }
}

// 展示RSA密钥信息
void print_key_info(EVP_PKEY *pkey) {
    printf("\n--- RSA密钥信息 ---\n");
    
    // 获取密钥位数
    int bits = EVP_PKEY_bits(pkey);
    printf("密钥长度: %d 位\n", bits);
    
    // 获取密钥大小（字节）
    int size = EVP_PKEY_size(pkey);
    printf("密钥大小: %d 字节\n", size);
    
    // RSA密钥长度限制了可加密的最大数据长度
    printf("\n重要提示:\n");
    printf("- OAEP填充: 最大明文长度 = 密钥长度(字节) - 2 - 2*哈希长度\n");
    printf("  对于2048位RSA + SHA-256: 最大明文 = 256 - 2 - 2*32 = 190 字节\n");
    printf("- PKCS#1 v1.5填充: 最大明文长度 = 密钥长度(字节) - 11\n");
    printf("  对于2048位RSA: 最大明文 = 256 - 11 = 245 字节\n");
    printf("- 对于大数据，应使用混合加密: RSA加密对称密钥，对称密钥加密实际数据\n");
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    printf("╔════════════════════════════════════════════════════════════╗\n");
    printf("║          OpenSSL EVP RSA 加解密演示程序                   ║\n");
    printf("╚════════════════════════════════════════════════════════════╝\n");

    // 生成2048位RSA密钥对
    EVP_PKEY *pkey = generate_rsa_keypair(2048);
    if (!pkey) {
        printf("密钥生成失败，程序退出。\n");
        return 1;
    }

    // 显示密钥信息
    print_key_info(pkey);

    // 保存密钥到文件 (可选)
    save_keys_to_file(pkey, "public_key.pem", "private_key.pem");

    // 测试OAEP填充模式 (推荐)
    test_rsa_oaep(pkey);

    // 测试PKCS#1 v1.5填充模式 (传统)
    test_rsa_pkcs1(pkey);

    // 演示：从文件加载密钥并使用
    printf("\n=== 演示从文件加载密钥 ===\n");
    EVP_PKEY *loaded_pubkey = load_public_key("public_key.pem");
    EVP_PKEY *loaded_privkey = load_private_key("private_key.pem");
    
    if (loaded_pubkey && loaded_privkey) {
        printf("✓ 密钥加载成功！\n");
        
        // 使用加载的密钥进行加密测试
        const unsigned char *test_msg = (unsigned char *)"Test with loaded keys!";
        unsigned char cipher[512], plain[512];
        
        int cipher_len = rsa_encrypt(loaded_pubkey, test_msg, strlen((char*)test_msg), 
                                     cipher, RSA_PKCS1_OAEP_PADDING);
        if (cipher_len > 0) {
            printf("使用加载的公钥加密成功\n");
            
            int plain_len = rsa_decrypt(loaded_privkey, cipher, cipher_len, 
                                        plain, RSA_PKCS1_OAEP_PADDING);
            if (plain_len > 0) {
                plain[plain_len] = '\0';
                printf("使用加载的私钥解密成功: %s\n", plain);
            }
        }
        
        EVP_PKEY_free(loaded_pubkey);
        EVP_PKEY_free(loaded_privkey);
    }

    // 释放密钥
    EVP_PKEY_free(pkey);

    printf("\n程序执行完毕。\n");
    return 0;
}
