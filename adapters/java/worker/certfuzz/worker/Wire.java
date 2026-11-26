// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

import java.util.Arrays;

/**
 * The byte-level primitives of the adapter protocol: a bounds-checked reader and a capped writer. This class owns
 * integer and length-prefix encoding and UTF-8; it must not know any message.
 */
final class Wire {
    private Wire() {}

    /** A violation of the encoding rules by the peer; the text is ASCII. */
    static final class DecodeException extends Exception {
        private static final long serialVersionUID = 1L;

        DecodeException(String message) {
            super(message);
        }
    }

    /** A message that would not fit the cap of its writer. */
    static final class TooLarge extends RuntimeException {
        private static final long serialVersionUID = 1L;

        TooLarge() {
            super("the frame does not fit max_frame");
        }
    }

    /** A cursor over {@code buf[start, end)}. Every read checks what remains before it moves. */
    static final class Reader {
        private final byte[] buf;
        private int pos;
        private final int end;

        Reader(byte[] buf, int start, int end) {
            this.buf = buf;
            this.pos = start;
            this.end = end;
        }

        int left() {
            return end - pos;
        }

        int pos() {
            return pos;
        }

        /** Takes {@code n} octets and returns where they start. */
        int take(long n) throws DecodeException {
            if (n > left()) {
                throw new DecodeException("truncated message");
            }
            int at = pos;
            pos += (int) n;
            return at;
        }

        int u8() throws DecodeException {
            return buf[take(1)] & 0xff;
        }

        int u16() throws DecodeException {
            int at = take(2);
            return (buf[at] & 0xff) | (buf[at + 1] & 0xff) << 8;
        }

        /** A u32 as a non-negative long. */
        long u32() throws DecodeException {
            int at = take(4);
            return (buf[at] & 0xffL)
                    | (buf[at + 1] & 0xffL) << 8
                    | (buf[at + 2] & 0xffL) << 16
                    | (buf[at + 3] & 0xffL) << 24;
        }

        long i64() throws DecodeException {
            int at = take(8);
            long v = 0;
            for (int i = 7; i >= 0; i--) {
                v = v << 8 | (buf[at + i] & 0xffL);
            }
            return v;
        }

        boolean bool() throws DecodeException {
            int b = u8();
            if (b > 1) {
                throw new DecodeException("a boolean that is neither 0 nor 1");
            }
            return b == 1;
        }

        /**
         * A u32 length and that many octets, as a reader over them; the length is checked against what remains
         * before anything is formed.
         */
        Reader bytes() throws DecodeException {
            long len = u32();
            if (len > left()) {
                throw new DecodeException("length exceeds the message");
            }
            int at = take(len);
            return new Reader(buf, at, at + (int) len);
        }

        /** The remaining octets, copied; the reader is then at its end. */
        byte[] rest() {
            byte[] out = Arrays.copyOfRange(buf, pos, end);
            pos = end;
            return out;
        }

        /** Moves to the end without copying. */
        void skipRest() {
            pos = end;
        }

        /** Whether every remaining octet is at most 0x7f. */
        boolean restIsAscii() {
            for (int i = pos; i < end; i++) {
                if (buf[i] < 0) {
                    return false;
                }
            }
            return true;
        }
    }

    /** An append-only buffer that refuses to grow beyond {@code cap} octets. */
    static final class Writer {
        private byte[] buf = new byte[256];
        private int len;
        private final int cap;

        Writer(int cap) {
            this.cap = cap;
        }

        int length() {
            return len;
        }

        private void reserve(long extra) {
            if (extra > cap - len) {
                throw new TooLarge();
            }
            int want = len + (int) extra;
            if (want > buf.length) {
                int size = buf.length;
                while (size < want) {
                    size = size > cap / 2 ? cap : size * 2;
                }
                buf = Arrays.copyOf(buf, Math.max(size, want));
            }
        }

        void put(byte[] p) {
            put(p, 0, p.length);
        }

        void put(byte[] p, int off, int n) {
            reserve(n);
            System.arraycopy(p, off, buf, len, n);
            len += n;
        }

        void u8(int v) {
            reserve(1);
            buf[len++] = (byte) v;
        }

        void bool(boolean v) {
            u8(v ? 1 : 0);
        }

        void u16(int v) {
            u8(v);
            u8(v >>> 8);
        }

        void u32(long v) {
            for (int i = 0; i < 4; i++) {
                u8((int) (v >>> (8 * i)));
            }
        }

        void i64(long v) {
            for (int i = 0; i < 8; i++) {
                u8((int) (v >>> (8 * i)));
            }
        }

        /** A u32 length and the octets. */
        void bytes(byte[] p) {
            u32(p.length);
            put(p);
        }

        /** Overwrites the u32 at {@code at} with {@code v}. */
        void patchU32(int at, long v) {
            for (int i = 0; i < 4; i++) {
                buf[at + i] = (byte) (v >>> (8 * i));
            }
        }

        byte[] toArray() {
            return Arrays.copyOf(buf, len);
        }
    }

    private static final byte[] REPLACEMENT = {(byte) 0xef, (byte) 0xbf, (byte) 0xbd};

    /**
     * Appends {@code s} as UTF-8, with every unpaired surrogate (the only text a Java string can hold that UTF-8
     * cannot) replaced by U+FFFD, as the spec asks of a detail that is not valid text (5.4).
     */
    static void utf8Lossy(Writer w, String s) {
        for (int i = 0; i < s.length(); ) {
            int c = s.codePointAt(i);
            i += Character.charCount(c);
            if (c < 0x80) {
                w.u8(c);
            } else if (c < 0x800) {
                w.u8(0xc0 | c >> 6);
                w.u8(0x80 | c & 0x3f);
            } else if (c >= 0xd800 && c <= 0xdfff) {
                w.put(REPLACEMENT);
            } else if (c < 0x10000) {
                w.u8(0xe0 | c >> 12);
                w.u8(0x80 | c >> 6 & 0x3f);
                w.u8(0x80 | c & 0x3f);
            } else {
                w.u8(0xf0 | c >> 18);
                w.u8(0x80 | c >> 12 & 0x3f);
                w.u8(0x80 | c >> 6 & 0x3f);
                w.u8(0x80 | c & 0x3f);
            }
        }
    }

    /** Whether {@code s} has no unpaired surrogate, so that it has a UTF-8 encoding. */
    static boolean isText(String s) {
        for (int i = 0; i < s.length(); ) {
            int c = s.codePointAt(i);
            if (c >= 0xd800 && c <= 0xdfff) {
                return false;
            }
            i += Character.charCount(c);
        }
        return true;
    }

    /** Whether {@code p[off, off + n)} is UTF-8 (RFC 3629: no surrogates, no overlong forms). */
    static boolean utf8Valid(byte[] p, int off, int n) {
        int i = off;
        int end = off + n;
        while (i < end) {
            int b0 = p[i] & 0xff;
            int len;
            int lo = 0x80;
            int hi = 0xbf;
            if (b0 < 0x80) {
                i++;
                continue;
            } else if (b0 >= 0xc2 && b0 <= 0xdf) {
                len = 2;
            } else if (b0 >= 0xe0 && b0 <= 0xef) {
                len = 3;
                if (b0 == 0xe0) {
                    lo = 0xa0;
                }
                if (b0 == 0xed) {
                    hi = 0x9f;
                }
            } else if (b0 >= 0xf0 && b0 <= 0xf4) {
                len = 4;
                if (b0 == 0xf0) {
                    lo = 0x90;
                }
                if (b0 == 0xf4) {
                    hi = 0x8f;
                }
            } else {
                return false;
            }
            if (end - i < len) {
                return false;
            }
            int b1 = p[i + 1] & 0xff;
            if (b1 < lo || b1 > hi) {
                return false;
            }
            for (int k = 2; k < len; k++) {
                int b = p[i + k] & 0xff;
                if (b < 0x80 || b > 0xbf) {
                    return false;
                }
            }
            i += len;
        }
        return true;
    }
}
