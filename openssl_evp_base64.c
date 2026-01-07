#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <openssl/evp.h>
#include <openssl/err.h>

// OpenSSL 3.x Base64 演示（使用 EVP_Encode* / EVP_Decode* 新上下文接口）

static void print_hex(const char *label, const unsigned char *data, int len) {
    printf("%-18s: ", label);
    for (int i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

// 返回 1 表示成功，0 表示失败
static int base64_encode(const unsigned char *in, int in_len, unsigned char *out, int *out_len) {
    int len = 0, total = 0;
    EVP_ENCODE_CTX *ctx = EVP_ENCODE_CTX_new();
    if (!ctx) return 0;

    EVP_EncodeInit(ctx);

    EVP_EncodeUpdate(ctx, out, &len, in, in_len);
    total += len;

    EVP_EncodeFinal(ctx, out + total, &len);
    total += len;

    *out_len = total;
    EVP_ENCODE_CTX_free(ctx);
    return 1;
}

// 返回 1 表示成功，0 表示失败
static int base64_decode(const unsigned char *in, int in_len, unsigned char *out, int *out_len) {
    int len = 0, total = 0;
    EVP_ENCODE_CTX *ctx = EVP_ENCODE_CTX_new();
    if (!ctx) return 0;

    EVP_DecodeInit(ctx);

    if (EVP_DecodeUpdate(ctx, out, &len, in, in_len) < 0) {
        EVP_ENCODE_CTX_free(ctx);
        return 0;
    }
    total += len;

    if (EVP_DecodeFinal(ctx, out + total, &len) < 0) {
        EVP_ENCODE_CTX_free(ctx);
        return 0;
    }
    total += len;

    *out_len = total;
    EVP_ENCODE_CTX_free(ctx);
    return 1;
}

static void demo_base64_roundtrip(void) {
    const unsigned char *message = (const unsigned char *)"OpenSSL EVP Base64 with modern API";
    const int msg_len = (int)strlen((const char *)message);

    // Base64 后长度大约为 4/3，再加终止符
    unsigned char encoded[128];
    unsigned char decoded[128];
    int enc_len = 0, dec_len = 0;

    printf("\n--- Base64 编码 ---\n");
    if (!base64_encode(message, msg_len, encoded, &enc_len)) {
        printf("编码失败\n");
        return;
    }
    encoded[enc_len] = '\0';
    printf("原始文本: %s\n", message);
    printf("Base64   : %s\n", encoded);

    printf("\n--- Base64 解码 ---\n");
    if (!base64_decode(encoded, enc_len, decoded, &dec_len)) {
        printf("解码失败\n");
        return;
    }
    decoded[dec_len] = '\0';
    printf("解码结果: %s\n", decoded);

    if (dec_len == msg_len && memcmp(message, decoded, msg_len) == 0) {
        printf("✓ 回环验证成功，数据一致\n");
    } else {
        printf("✗ 回环验证失败\n");
    }

    print_hex("原始字节", message, msg_len);
    print_hex("解码字节", decoded, dec_len);
}

static void print_usage(void) {
    printf("\n提示: 该示例使用 EVP_ENCODE_CTX_new/free 动态分配上下文\n");
    printf("     这是 OpenSSL 1.1.0+ / 3.x 推荐的写法，替代了过时的栈上分配方式。\n");
    printf("     注意：默认编码器可能会在输出末尾添加换行符。\n");
}

int main(void) {
    SetConsoleOutputCP(CP_UTF8);
    printf("OpenSSL Base64 EVP 示例 (现代 API)\n");
    printf("=================================\n");

    demo_base64_roundtrip();
    print_usage();
    return 0;
}
