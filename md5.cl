// OpenCL C 1.2 MD5. Digest words are the final A,B,C,D registers.
// Their little-endian bytes are the standard 16-byte MD5 digest.

inline uint rotl(uint x, uint n) {
    return (x << n) | (x >> (32u - n));
}

inline uint md5_f(uint x, uint y, uint z) { return (x & y) | (~x & z); }
inline uint md5_g(uint x, uint y, uint z) { return (x & z) | (y & ~z); }
inline uint md5_h(uint x, uint y, uint z) { return x ^ y ^ z; }
inline uint md5_i(uint x, uint y, uint z) { return y ^ (x | ~z); }

inline void md5_step(uint *a, uint b, uint f, uint x, uint t, uint s) {
    *a = b + rotl(*a + f + x + t, s);
}

void md5_block(uint *a0, uint *b0, uint *c0, uint *d0, __private uint *w) {
    uint a = *a0;
    uint b = *b0;
    uint c = *c0;
    uint d = *d0;

    md5_step(&a, b, md5_f(b, c, d), w[0], 0xd76aa478u, 7u);
    md5_step(&d, a, md5_f(a, b, c), w[1], 0xe8c7b756u, 12u);
    md5_step(&c, d, md5_f(d, a, b), w[2], 0x242070dbu, 17u);
    md5_step(&b, c, md5_f(c, d, a), w[3], 0xc1bdceeeu, 22u);
    md5_step(&a, b, md5_f(b, c, d), w[4], 0xf57c0fafu, 7u);
    md5_step(&d, a, md5_f(a, b, c), w[5], 0x4787c62au, 12u);
    md5_step(&c, d, md5_f(d, a, b), w[6], 0xa8304613u, 17u);
    md5_step(&b, c, md5_f(c, d, a), w[7], 0xfd469501u, 22u);
    md5_step(&a, b, md5_f(b, c, d), w[8], 0x698098d8u, 7u);
    md5_step(&d, a, md5_f(a, b, c), w[9], 0x8b44f7afu, 12u);
    md5_step(&c, d, md5_f(d, a, b), w[10], 0xffff5bb1u, 17u);
    md5_step(&b, c, md5_f(c, d, a), w[11], 0x895cd7beu, 22u);
    md5_step(&a, b, md5_f(b, c, d), w[12], 0x6b901122u, 7u);
    md5_step(&d, a, md5_f(a, b, c), w[13], 0xfd987193u, 12u);
    md5_step(&c, d, md5_f(d, a, b), w[14], 0xa679438eu, 17u);
    md5_step(&b, c, md5_f(c, d, a), w[15], 0x49b40821u, 22u);

    md5_step(&a, b, md5_g(b, c, d), w[1], 0xf61e2562u, 5u);
    md5_step(&d, a, md5_g(a, b, c), w[6], 0xc040b340u, 9u);
    md5_step(&c, d, md5_g(d, a, b), w[11], 0x265e5a51u, 14u);
    md5_step(&b, c, md5_g(c, d, a), w[0], 0xe9b6c7aau, 20u);
    md5_step(&a, b, md5_g(b, c, d), w[5], 0xd62f105du, 5u);
    md5_step(&d, a, md5_g(a, b, c), w[10], 0x02441453u, 9u);
    md5_step(&c, d, md5_g(d, a, b), w[15], 0xd8a1e681u, 14u);
    md5_step(&b, c, md5_g(c, d, a), w[4], 0xe7d3fbc8u, 20u);
    md5_step(&a, b, md5_g(b, c, d), w[9], 0x21e1cde6u, 5u);
    md5_step(&d, a, md5_g(a, b, c), w[14], 0xc33707d6u, 9u);
    md5_step(&c, d, md5_g(d, a, b), w[3], 0xf4d50d87u, 14u);
    md5_step(&b, c, md5_g(c, d, a), w[8], 0x455a14edu, 20u);
    md5_step(&a, b, md5_g(b, c, d), w[13], 0xa9e3e905u, 5u);
    md5_step(&d, a, md5_g(a, b, c), w[2], 0xfcefa3f8u, 9u);
    md5_step(&c, d, md5_g(d, a, b), w[7], 0x676f02d9u, 14u);
    md5_step(&b, c, md5_g(c, d, a), w[12], 0x8d2a4c8au, 20u);

    md5_step(&a, b, md5_h(b, c, d), w[5], 0xfffa3942u, 4u);
    md5_step(&d, a, md5_h(a, b, c), w[8], 0x8771f681u, 11u);
    md5_step(&c, d, md5_h(d, a, b), w[11], 0x6d9d6122u, 16u);
    md5_step(&b, c, md5_h(c, d, a), w[14], 0xfde5380cu, 23u);
    md5_step(&a, b, md5_h(b, c, d), w[1], 0xa4beea44u, 4u);
    md5_step(&d, a, md5_h(a, b, c), w[4], 0x4bdecfa9u, 11u);
    md5_step(&c, d, md5_h(d, a, b), w[7], 0xf6bb4b60u, 16u);
    md5_step(&b, c, md5_h(c, d, a), w[10], 0xbebfbc70u, 23u);
    md5_step(&a, b, md5_h(b, c, d), w[13], 0x289b7ec6u, 4u);
    md5_step(&d, a, md5_h(a, b, c), w[0], 0xeaa127fau, 11u);
    md5_step(&c, d, md5_h(d, a, b), w[3], 0xd4ef3085u, 16u);
    md5_step(&b, c, md5_h(c, d, a), w[6], 0x04881d05u, 23u);
    md5_step(&a, b, md5_h(b, c, d), w[9], 0xd9d4d039u, 4u);
    md5_step(&d, a, md5_h(a, b, c), w[12], 0xe6db99e5u, 11u);
    md5_step(&c, d, md5_h(d, a, b), w[15], 0x1fa27cf8u, 16u);
    md5_step(&b, c, md5_h(c, d, a), w[2], 0xc4ac5665u, 23u);

    md5_step(&a, b, md5_i(b, c, d), w[0], 0xf4292244u, 6u);
    md5_step(&d, a, md5_i(a, b, c), w[7], 0x432aff97u, 10u);
    md5_step(&c, d, md5_i(d, a, b), w[14], 0xab9423a7u, 15u);
    md5_step(&b, c, md5_i(c, d, a), w[5], 0xfc93a039u, 21u);
    md5_step(&a, b, md5_i(b, c, d), w[12], 0x655b59c3u, 6u);
    md5_step(&d, a, md5_i(a, b, c), w[3], 0x8f0ccc92u, 10u);
    md5_step(&c, d, md5_i(d, a, b), w[10], 0xffeff47du, 15u);
    md5_step(&b, c, md5_i(c, d, a), w[1], 0x85845dd1u, 21u);
    md5_step(&a, b, md5_i(b, c, d), w[8], 0x6fa87e4fu, 6u);
    md5_step(&d, a, md5_i(a, b, c), w[15], 0xfe2ce6e0u, 10u);
    md5_step(&c, d, md5_i(d, a, b), w[6], 0xa3014314u, 15u);
    md5_step(&b, c, md5_i(c, d, a), w[13], 0x4e0811a1u, 21u);
    md5_step(&a, b, md5_i(b, c, d), w[4], 0xf7537e82u, 6u);
    md5_step(&d, a, md5_i(a, b, c), w[11], 0xbd3af235u, 10u);
    md5_step(&c, d, md5_i(d, a, b), w[2], 0x2ad7d2bbu, 15u);
    md5_step(&b, c, md5_i(c, d, a), w[9], 0xeb86d391u, 21u);

    *a0 += a;
    *b0 += b;
    *c0 += c;
    *d0 += d;
}

uint load_le_global(__global const uchar *p) {
    return (uint)p[0] | ((uint)p[1] << 8) | ((uint)p[2] << 16) | ((uint)p[3] << 24);
}

uint load_le_private(__private const uchar *p) {
    return (uint)p[0] | ((uint)p[1] << 8) | ((uint)p[2] << 16) | ((uint)p[3] << 24);
}

void md5_string(__global const uchar *p, uint len, uint *outA, uint *outB, uint *outC, uint *outD) {
    uint a = 0x67452301u;
    uint b = 0xefcdab89u;
    uint c = 0x98badcfeu;
    uint d = 0x10325476u;

    uint full = len & ~63u;
    uint off = 0;
    while (off < full) {
        uint w[16];
        for (int i = 0; i < 16; i++) {
            w[i] = load_le_global(p + off + (uint)i * 4u);
        }
        md5_block(&a, &b, &c, &d, w);
        off += 64u;
    }

    uchar buf[128];
    for (int i = 0; i < 128; i++) {
        buf[i] = 0;
    }
    uint rem = len - full;
    for (uint i = 0; i < rem; i++) {
        buf[i] = p[full + i];
    }
    buf[rem] = 0x80;

    uint len_at = 56u;
    uint blocks = 1u;
    if (rem >= 56u) {
        len_at = 120u;
        blocks = 2u;
    }
    ulong bits = (ulong)len * 8ul;
    for (int i = 0; i < 8; i++) {
        buf[len_at + i] = (uchar)((bits >> (8 * i)) & 0xffu);
    }
    for (uint blk = 0; blk < blocks; blk++) {
        uint w[16];
        uint base = blk * 64u;
        for (int i = 0; i < 16; i++) {
            w[i] = load_le_private(buf + base + (uint)i * 4u);
        }
        md5_block(&a, &b, &c, &d, w);
    }
    *outA = a;
    *outB = b;
    *outC = c;
    *outD = d;
}

__kernel void md5_scan(
    __global const uchar *text,
    __global const uint *offsets,
    __global const uint *lengths,
    uint n,
    uint t0,
    uint t1,
    uint t2,
    uint t3,
    __global uchar *flags)
{
    uint i = get_global_id(0);
    if (i >= n) {
        return;
    }
    uint a, b, c, d;
    md5_string(text + offsets[i], lengths[i], &a, &b, &c, &d);
    flags[i] = (a == t0 && b == t1 && c == t2 && d == t3) ? 1 : 0;
}

// One-block kernel for strings of 0-50 bytes. The host must not launch
// this for longer strings; a longer length writes a miss rather than a
// wrong digest.
__kernel void md5_scan1(
    __global const uchar *text,
    __global const uint *offsets,
    __global const uint *lengths,
    uint n,
    uint t0,
    uint t1,
    uint t2,
    uint t3,
    __global uchar *flags)
{
    uint i = get_global_id(0);
    if (i >= n) {
        return;
    }
    uint len = lengths[i];
    if (len > 50u) {
        flags[i] = 0;
        return;
    }
    __global const uchar *p = text + offsets[i];
    uchar buf[64];
    for (int k = 0; k < 64; k++) {
        buf[k] = 0;
    }
    for (uint k = 0; k < len; k++) {
        buf[k] = p[k];
    }
    buf[len] = 0x80;
    ulong bits = (ulong)len * 8ul;
    for (int k = 0; k < 8; k++) {
        buf[56 + k] = (uchar)((bits >> (8 * k)) & 0xffu);
    }
    uint w[16];
    for (int k = 0; k < 16; k++) {
        w[k] = load_le_private(buf + (uint)k * 4u);
    }
    uint a = 0x67452301u;
    uint b = 0xefcdab89u;
    uint c = 0x98badcfeu;
    uint d = 0x10325476u;
    md5_block(&a, &b, &c, &d, w);
    flags[i] = (a == t0 && b == t1 && c == t2 && d == t3) ? 1 : 0;
}
