// Hashcat-style rule interpreter. Must match rules.go.
// One work-item walks a stride of (word, rule) pairs, applies the rule
// in private memory, and atomic_min's the earliest matching pair index.

#pragma OPENCL EXTENSION cl_khr_global_int32_base_atomics : enable

#define RP_SIZE 256
#define RULE_STRIDE 125
#define POS_SAVED 255

__constant uchar cshift_tbl[256] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 16, 5, 16, 16, 16, 17, 5, 17, 25, 18, 22, 16, 114, 16, 16,
    25, 16, 114, 16, 16, 16, 104, 17, 18, 17, 1, 1, 16, 22, 16, 16,
    114, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
    32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 104, 114,
    30, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32,
    32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 30, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

int cl_is_lower(uchar c) { return c >= 'a' && c <= 'z'; }
int cl_is_upper(uchar c) { return c >= 'A' && c <= 'Z'; }
int cl_is_alpha(uchar c) { return cl_is_lower(c) || cl_is_upper(c); }

int cl_resolve_pos(uchar p, int pos_mem, int *ok) {
    if (p == POS_SAVED) {
        if (pos_mem < 0) {
            *ok = 0;
            return 0;
        }
        return pos_mem;
    }
    return (int)p;
}

int cl_delete_at(__private uchar *buf, int n, int pos) {
    int i;
    if (pos >= n) {
        return n;
    }
    for (i = pos; i < n - 1; i++) {
        buf[i] = buf[i + 1];
    }
    return n - 1;
}

int cl_insert_at(__private uchar *buf, int n, int pos, uchar c) {
    int i;
    if (pos > n || n + 1 >= RP_SIZE) {
        return n;
    }
    for (i = n; i > pos; i--) {
        buf[i] = buf[i - 1];
    }
    buf[pos] = c;
    return n + 1;
}

int cl_insert_every(__private uchar *buf, int n, int every, uchar c) {
    int out_len, src, dest;
    if (every == 0 || every >= n + 1) {
        return n;
    }
    out_len = n + (n - (n % every)) / every;
    if (out_len >= RP_SIZE) {
        return n;
    }
    src = n;
    dest = out_len;
    while (src > 0) {
        if ((src % every) == 0) {
            dest--;
            buf[dest] = c;
        }
        dest--;
        src--;
        buf[dest] = buf[src];
    }
    return out_len;
}

__constant uchar hex_lo[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };
__constant uchar hex_up[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F' };

int cl_to_hex(__private uchar *buf, int n, int upper) {
    int pos;
    if (n * 2 >= RP_SIZE) {
        return n;
    }
    for (pos = n - 1; pos >= 0; pos--) {
        uchar hi = (uchar)(buf[pos] >> 4);
        uchar lo = (uchar)(buf[pos] & 15);
        buf[pos * 2 + 1] = upper ? hex_up[lo] : hex_lo[lo];
        buf[pos * 2] = upper ? hex_up[hi] : hex_lo[hi];
    }
    return n * 2;
}

void cl_title(__private uchar *buf, int n, uchar sep) {
    int i;
    int upper_next = 1;
    for (i = 0; i < n; i++) {
        if (buf[i] == sep) {
            upper_next = 1;
            continue;
        }
        if (upper_next) {
            upper_next = 0;
            if (cl_is_lower(buf[i])) {
                buf[i] ^= 0x20;
            }
        } else if (cl_is_upper(buf[i])) {
            buf[i] ^= 0x20;
        }
    }
    if (n > 0 && cl_is_lower(buf[0])) {
        buf[0] ^= 0x20;
    }
}

int cl_apply_op(__private uchar *buf, int n, uchar code, uchar p0, uchar p1, uchar p2, int *pos_mem) {
    int pos, pos2, ok, i, j, extra, times, orig, k, seen, cnt, need, count;
    uchar c;
    ok = 1;
    switch (code) {
    case ':':
    case ' ':
    case 'a':
        return n;
    case 'l':
        for (i = 0; i < n; i++) {
            if (cl_is_upper(buf[i])) buf[i] ^= 0x20;
        }
        return n;
    case 'u':
        for (i = 0; i < n; i++) {
            if (cl_is_lower(buf[i])) buf[i] ^= 0x20;
        }
        return n;
    case 'c':
        for (i = 0; i < n; i++) {
            if (cl_is_upper(buf[i])) buf[i] ^= 0x20;
        }
        if (n > 0 && cl_is_lower(buf[0])) buf[0] ^= 0x20;
        return n;
    case 'C':
        for (i = 0; i < n; i++) {
            if (cl_is_lower(buf[i])) buf[i] ^= 0x20;
        }
        if (n > 0 && cl_is_upper(buf[0])) buf[0] ^= 0x20;
        return n;
    case 't':
        for (i = 0; i < n; i++) {
            if (cl_is_alpha(buf[i])) buf[i] ^= 0x20;
        }
        return n;
    case 'S':
        for (i = 0; i < n; i++) buf[i] ^= cshift_tbl[buf[i]];
        return n;
    case 'T':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos < n && cl_is_alpha(buf[pos])) buf[pos] ^= 0x20;
        return n;
    case '3':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        seen = 0;
        for (i = 0; i < n; i++) {
            if (buf[i] != p1) continue;
            if (seen == pos) {
                if (i + 1 < n && cl_is_alpha(buf[i + 1])) buf[i + 1] ^= 0x20;
                break;
            }
            seen++;
        }
        return n;
    case 'r':
        for (i = 0, j = n - 1; i < j; i++, j--) {
            c = buf[i];
            buf[i] = buf[j];
            buf[j] = c;
        }
        return n;
    case 'd':
        if (n * 2 >= RP_SIZE) return n;
        for (i = 0; i < n; i++) buf[n + i] = buf[i];
        return n * 2;
    case 'p':
        times = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (n * (times + 1) >= RP_SIZE) return n;
        orig = n;
        for (k = 0; k < times; k++) {
            for (i = 0; i < orig; i++) buf[n + i] = buf[i];
            n += orig;
        }
        return n;
    case 'f':
        if (n * 2 >= RP_SIZE) return n;
        for (i = 0; i < n; i++) buf[n + i] = buf[i];
        for (i = 0, j = n - 1; i < j; i++, j--) {
            c = buf[n + i];
            buf[n + i] = buf[n + j];
            buf[n + j] = c;
        }
        return n * 2;
    case '{':
        if (n > 1) {
            c = buf[0];
            for (i = 0; i < n - 1; i++) buf[i] = buf[i + 1];
            buf[n - 1] = c;
        }
        return n;
    case '}':
        if (n > 1) {
            c = buf[n - 1];
            for (i = n - 1; i > 0; i--) buf[i] = buf[i - 1];
            buf[0] = c;
        }
        return n;
    case '$':
        if (n + 1 >= RP_SIZE) return n;
        buf[n] = p0;
        return n + 1;
    case '^':
        if (n + 1 >= RP_SIZE) return n;
        for (i = n; i > 0; i--) buf[i] = buf[i - 1];
        buf[0] = p0;
        return n + 1;
    case '[':
        return cl_delete_at(buf, n, 0);
    case ']':
        return cl_delete_at(buf, n, n > 0 ? n - 1 : 0);
    case 'D':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        return cl_delete_at(buf, n, pos);
    case 'x':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        pos2 = cl_resolve_pos(p1, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos >= n || pos + pos2 > n) return n;
        for (i = 0; i < pos2; i++) buf[i] = buf[pos + i];
        return pos2;
    case 'O':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        pos2 = cl_resolve_pos(p1, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos >= n || pos + pos2 > n) return n;
        for (i = pos; i < n - pos2; i++) buf[i] = buf[i + pos2];
        return n - pos2;
    case 'i':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        return cl_insert_at(buf, n, pos, p1);
    case 'v':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        return cl_insert_every(buf, n, pos, p1);
    case 'o':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos >= n) return n;
        buf[pos] = p1;
        return n;
    case '\'':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos >= n) return n;
        return pos;
    case 's':
        for (i = 0; i < n; i++) {
            if (buf[i] == p0) buf[i] = p1;
        }
        return n;
    case 'N':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        cnt = 0;
        for (i = 0; i < n; i++) {
            if (buf[i] != p1) continue;
            if (cnt == pos) {
                buf[i] = p2;
                break;
            }
            cnt++;
        }
        return n;
    case '@':
        j = 0;
        for (i = 0; i < n; i++) {
            if (buf[i] == p0) continue;
            buf[j++] = buf[i];
        }
        return j;
    case 'z':
        extra = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (n == 0 || n + extra >= RP_SIZE) return n;
        c = buf[0];
        for (i = n - 1; i >= 0; i--) buf[i + extra] = buf[i];
        for (i = 0; i < extra; i++) buf[i] = c;
        return n + extra;
    case 'Z':
        extra = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (n == 0 || n + extra >= RP_SIZE) return n;
        c = buf[n - 1];
        for (i = 0; i < extra; i++) buf[n + i] = c;
        return n + extra;
    case 'q':
        if (n * 2 >= RP_SIZE) return n;
        for (i = n - 1; i >= 0; i--) {
            buf[i * 2] = buf[i];
            buf[i * 2 + 1] = buf[i];
        }
        return n * 2;
    case 'h':
        return cl_to_hex(buf, n, 0);
    case 'H':
        return cl_to_hex(buf, n, 1);
    case 'k':
        if (n >= 2) {
            c = buf[0];
            buf[0] = buf[1];
            buf[1] = c;
        }
        return n;
    case 'K':
        if (n >= 2) {
            c = buf[n - 1];
            buf[n - 1] = buf[n - 2];
            buf[n - 2] = c;
        }
        return n;
    case '*':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        pos2 = cl_resolve_pos(p1, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos < n && pos2 < n) {
            c = buf[pos];
            buf[pos] = buf[pos2];
            buf[pos2] = c;
        }
        return n;
    case 'L':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos < n) buf[pos] <<= 1;
        return n;
    case 'R':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos < n) buf[pos] >>= 1;
        return n;
    case '+':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos < n) buf[pos]++;
        return n;
    case '-':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos < n) buf[pos]--;
        return n;
    case 'B':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos < n) buf[pos] += p1;
        return n;
    case '.':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos + 1 < n) buf[pos] = buf[pos + 1];
        return n;
    case ',':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos > 0 && pos < n) buf[pos] = buf[pos - 1];
        return n;
    case 'y':
        k = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (k > n || n + k >= RP_SIZE) return n;
        for (i = n - 1; i >= 0; i--) buf[i + k] = buf[i];
        return n + k;
    case 'Y':
        k = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (k > n || n + k >= RP_SIZE) return n;
        for (i = 0; i < k; i++) buf[n + i] = buf[n - k + i];
        return n + k;
    case 'e':
        cl_title(buf, n, p0);
        return n;
    case 'E':
        cl_title(buf, n, ' ');
        return n;
    case '<':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (n > pos) return -1;
        return n;
    case '>':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (n < pos) return -1;
        return n;
    case '_':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (n != pos) return -1;
        return n;
    case '!':
        for (i = 0; i < n; i++) {
            if (buf[i] == p0) return -1;
        }
        return n;
    case '/':
        for (i = 0; i < n; i++) {
            if (buf[i] == p0) {
                *pos_mem = i;
                return n;
            }
        }
        return -1;
    case '(':
        if (n == 0 || buf[0] != p0) return -1;
        return n;
    case ')':
        if (n == 0 || buf[n - 1] != p0) return -1;
        return n;
    case '=':
        pos = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (pos >= n || buf[pos] != p1) return -1;
        return n;
    case '%':
        need = cl_resolve_pos(p0, *pos_mem, &ok);
        if (!ok) return -1;
        if (need + 1 > n) return -1;
        count = 0;
        for (i = 0; i < n && count < need; i++) {
            if (buf[i] != p1) continue;
            count++;
            *pos_mem = i;
        }
        if (count < need) return -1;
        return n;
    default:
        return n;
    }
}

void md5_priv(__private const uchar *p, uint len, uint *oa, uint *ob, uint *oc, uint *od) {
    uint a = 0x67452301u;
    uint b = 0xefcdab89u;
    uint c = 0x98badcfeu;
    uint d = 0x10325476u;
    uint full = len & ~63u;
    uint off = 0;
    while (off < full) {
        uint w[16];
        int i;
        for (i = 0; i < 16; i++) {
            w[i] = load_le_private(p + off + (uint)i * 4u);
        }
        md5_block(&a, &b, &c, &d, w);
        off += 64u;
    }
    {
        uchar tail[128];
        uint rem = len - full;
        uint len_at = 56u;
        uint blocks = 1u;
        uint blk;
        int i;
        ulong bits;
        for (i = 0; i < 128; i++) tail[i] = 0;
        for (i = 0; i < (int)rem; i++) tail[i] = p[full + i];
        tail[rem] = 0x80;
        if (rem >= 56u) {
            len_at = 120u;
            blocks = 2u;
        }
        bits = (ulong)len * 8ul;
        for (i = 0; i < 8; i++) {
            tail[len_at + i] = (uchar)((bits >> (8 * i)) & 0xffu);
        }
        for (blk = 0; blk < blocks; blk++) {
            uint w[16];
            uint base = blk * 64u;
            for (i = 0; i < 16; i++) {
                w[i] = load_le_private(tail + base + (uint)i * 4u);
            }
            md5_block(&a, &b, &c, &d, w);
        }
    }
    *oa = a;
    *ob = b;
    *oc = c;
    *od = d;
}

__kernel void md5_rules(
    __global const uchar *text,
    __global const uint *offsets,
    __global const uint *lengths,
    uint nwords,
    __global const uchar *rules,
    uint nrules,
    uint t0,
    uint t1,
    uint t2,
    uint t3,
    __global int *best)
{
    uint gid = get_global_id(0);
    uint step = get_global_size(0);
    uint pairs;
    uint p;
    if (nrules == 0 || nwords == 0) {
        return;
    }
    pairs = nwords * nrules;
    for (p = gid; p < pairs; p += step) {
        uint word = p / nrules;
        uint rule = p - word * nrules;
        uint off = offsets[word];
        uint len = lengths[word];
        uchar buf[RP_SIZE];
        int n;
        int pos_mem;
        int rejected;
        uint k;
        uchar nops;
        __global const uchar *rp;
        uint a, b, c, d;
        if (len > RP_SIZE) {
            continue;
        }
        for (n = 0; n < (int)len; n++) {
            buf[n] = text[off + n];
        }
        n = (int)len;
        pos_mem = -1;
        rejected = 0;
        rp = rules + rule * RULE_STRIDE;
        nops = rp[0];
        for (k = 0; k < nops && k < 31u; k++) {
            uint base = 1u + k * 4u;
            int next = cl_apply_op(buf, n, rp[base], rp[base + 1], rp[base + 2], rp[base + 3], &pos_mem);
            if (next < 0) {
                rejected = 1;
                break;
            }
            n = next;
        }
        if (rejected) {
            continue;
        }
        md5_priv(buf, (uint)n, &a, &b, &c, &d);
        if (a == t0 && b == t1 && c == t2 && d == t3) {
            atomic_min(best, (int)p);
        }
    }
}
