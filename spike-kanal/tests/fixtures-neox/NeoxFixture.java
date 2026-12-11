import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Fixture uji silang .neox: JCE Java asli (javax.crypto saja, tanpa
 * Android/org.json — JSON dirakit & dibaca manual) meniru persis
 * BackupCrypto Android: PBKDF2 + AES-256-GCM + SHA-256 plaintext,
 * amplop JSON magic NEOXAI-BACKUP format 1.
 *
 * Salt/IV/waktu tetap supaya fixture deterministik dan bisa diulang.
 * Semua sandi di sini dummy uji.
 *
 * Mode:
 *   gen-password          <out>
 *   gen-password-nonascii <out>
 *   gen-session           <out>
 *   gen-legacy-sha1       <out>   (simulasi Android API 24-25:
 *                                  PBKDF2-HMAC-SHA1 630k, sandi dipotong
 *                                  ke byte rendah per char ala
 *                                  BouncyCastle lama, via Mac manual)
 *   verify-password       <file> <ascii|nonascii>
 *   verify-session        <file>
 *
 * verify mencetak PLAINTEXT=... dan SHA256-OK, keluar 1 bila gagal.
 */
public class NeoxFixture {

    static final String MAGIC = "NEOXAI-BACKUP";
    static final long CREATED_AT = 1734000000000L;
    static final String APP_VERSION = "1.47.26";
    static final String META = "{\"accounts\":3,\"groups\":1,\"cookies\":2}";

    static final String PW_ASCII = "sandi-uji-123";
    static final String PW_NONASCII = "caf\u00e9-\uD83D\uDE00-uji";
    static final String PW_LEGACY = "caf\u00e9-uji";

    static final String PT_PASSWORD = "{\"snapshot\":\"dari-java\",\"accounts\":3}";
    static final String PT_NONASCII = "{\"snapshot\":\"java-non-ascii-\u00e9\uD83D\uDE00\"}";
    static final String PT_SESSION = "{\"snapshot\":\"java-session\"}";
    static final String PT_LEGACY = "{\"snapshot\":\"java-warisan-sha1\"}";

    static byte[] fixedSalt() {
        byte[] s = new byte[16];
        for (int i = 0; i < s.length; i++) s[i] = (byte) i;
        return s;
    }

    static byte[] fixedIv() {
        byte[] iv = new byte[12];
        for (int i = 0; i < iv.length; i++) iv[i] = (byte) (0xA0 + i);
        return iv;
    }

    static byte[] fixedSessionKey() {
        byte[] k = new byte[32];
        for (int i = 0; i < k.length; i++) k[i] = (byte) i;
        return k;
    }

    static String b64(byte[] d) {
        return Base64.getEncoder().encodeToString(d);
    }

    static byte[] unb64(String s) {
        return Base64.getDecoder().decode(s);
    }

    static String sha256Hex(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    static byte[] deriveJce(char[] password, byte[] salt, String algo, int iterations)
            throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
        try {
            return SecretKeyFactory.getInstance(algo).generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    /** PBKDF2-HMAC-SHA1 manual dengan byte-rendah per char (BC lama). */
    static byte[] deriveLegacyLowByte(char[] password, byte[] salt, int iterations)
            throws Exception {
        byte[] pw = new byte[password.length];
        for (int i = 0; i < password.length; i++) pw[i] = (byte) (password[i] & 0xFF);
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(pw, "HmacSHA1"));
        byte[] dk = new byte[32];
        int hLen = mac.getMacLength();
        for (int block = 1; block <= 2; block++) {
            mac.update(salt);
            mac.update(new byte[] {0, 0, 0, (byte) block});
            byte[] u = mac.doFinal();
            byte[] t = u.clone();
            for (int i = 1; i < iterations; i++) {
                u = mac.doFinal(u);
                for (int j = 0; j < hLen; j++) t[j] ^= u[j];
            }
            int off = (block - 1) * hLen;
            System.arraycopy(t, 0, dk, off, Math.min(hLen, dk.length - off));
        }
        return dk;
    }

    static String buildEnvelope(String plaintext, byte[] key, String kind, String kdfJson)
            throws Exception {
        byte[] plain = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] iv = fixedIv();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, iv));
        byte[] data = cipher.doFinal(plain);
        StringBuilder sb = new StringBuilder();
        sb.append('{');
        sb.append("\"magic\":\"").append(MAGIC).append("\",");
        sb.append("\"format\":1,");
        sb.append("\"kind\":\"").append(kind).append("\",");
        sb.append("\"createdAt\":").append(CREATED_AT).append(',');
        sb.append("\"appVersion\":\"").append(APP_VERSION).append("\",");
        if (kdfJson != null) sb.append("\"kdf\":").append(kdfJson).append(',');
        sb.append("\"iv\":\"").append(b64(iv)).append("\",");
        sb.append("\"sha256\":\"").append(sha256Hex(plain)).append("\",");
        sb.append("\"meta\":").append(META).append(',');
        sb.append("\"data\":\"").append(b64(data)).append('"');
        sb.append('}');
        return sb.toString();
    }

    static String kdfJson(String algo, int iterations, byte[] salt) {
        return "{\"algo\":\"" + algo + "\",\"iterations\":" + iterations
                + ",\"salt\":\"" + b64(salt) + "\"}";
    }

    // ------------------------------------------------- baca JSON minimal

    static String getString(String json, String key) {
        String pat = "\"" + key + "\"";
        int i = json.indexOf(pat);
        if (i < 0) return null;
        i = json.indexOf(':', i + pat.length());
        if (i < 0) return null;
        i++;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= json.length() || json.charAt(i) != '"') return null;
        i++;
        StringBuilder sb = new StringBuilder();
        while (i < json.length()) {
            char c = json.charAt(i++);
            if (c == '"') break;
            if (c == '\\' && i < json.length()) {
                char e = json.charAt(i++);
                switch (e) {
                    case 'n': sb.append('\n'); break;
                    case 't': sb.append('\t'); break;
                    case 'r': sb.append('\r'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'u':
                        sb.append((char) Integer.parseInt(json.substring(i, i + 4), 16));
                        i += 4;
                        break;
                    default: sb.append(e);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    static long getLong(String json, String key) {
        String pat = "\"" + key + "\"";
        int i = json.indexOf(pat);
        if (i < 0) return 0;
        i = json.indexOf(':', i + pat.length());
        if (i < 0) return 0;
        i++;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        int j = i;
        if (j < json.length() && json.charAt(j) == '-') j++;
        while (j < json.length() && Character.isDigit(json.charAt(j))) j++;
        return Long.parseLong(json.substring(i, j));
    }

    static String decryptEnvelope(String json, byte[] key) throws Exception {
        byte[] iv = unb64(getString(json, "iv"));
        byte[] data = unb64(getString(json, "data"));
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, iv));
        byte[] plain = cipher.doFinal(data);
        String expected = getString(json, "sha256");
        if (expected != null && !expected.isEmpty() && !expected.equals(sha256Hex(plain))) {
            throw new IllegalStateException("Checksum tidak cocok");
        }
        return new String(plain, StandardCharsets.UTF_8);
    }

    static void checkMagic(String json) {
        if (!MAGIC.equals(getString(json, "magic"))) {
            throw new IllegalStateException("magic salah");
        }
        long format = getLong(json, "format");
        if (format < 1 || format > 1) throw new IllegalStateException("format: " + format);
    }

    // ------------------------------------------------------------- main

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("pakai: NeoxFixture <mode> <file> [ascii|nonascii]");
            System.exit(2);
        }
        String mode = args[0];
        Path file = Path.of(args[1]);
        switch (mode) {
            case "gen-password": {
                byte[] key = deriveJce(PW_ASCII.toCharArray(), fixedSalt(),
                        "PBKDF2WithHmacSHA256", 210_000);
                String env = buildEnvelope(PT_PASSWORD, key, "password",
                        kdfJson("PBKDF2WithHmacSHA256", 210_000, fixedSalt()));
                Files.writeString(file, env + "\n", StandardCharsets.UTF_8);
                System.out.println("GEN-OK " + file);
                break;
            }
            case "gen-password-nonascii": {
                byte[] key = deriveJce(PW_NONASCII.toCharArray(), fixedSalt(),
                        "PBKDF2WithHmacSHA256", 210_000);
                String env = buildEnvelope(PT_NONASCII, key, "password",
                        kdfJson("PBKDF2WithHmacSHA256", 210_000, fixedSalt()));
                Files.writeString(file, env + "\n", StandardCharsets.UTF_8);
                System.out.println("GEN-OK " + file);
                break;
            }
            case "gen-session": {
                String env = buildEnvelope(PT_SESSION, fixedSessionKey(), "session", null);
                Files.writeString(file, env + "\n", StandardCharsets.UTF_8);
                System.out.println("GEN-OK " + file);
                break;
            }
            case "gen-legacy-sha1": {
                byte[] key = deriveLegacyLowByte(PW_LEGACY.toCharArray(), fixedSalt(), 630_000);
                String env = buildEnvelope(PT_LEGACY, key, "password",
                        kdfJson("PBKDF2WithHmacSHA1", 630_000, fixedSalt()));
                Files.writeString(file, env + "\n", StandardCharsets.UTF_8);
                System.out.println("GEN-OK " + file);
                break;
            }
            case "verify-password": {
                String which = args.length > 2 ? args[2] : "ascii";
                String pw = "nonascii".equals(which) ? PW_NONASCII : PW_ASCII;
                String json = Files.readString(file, StandardCharsets.UTF_8);
                checkMagic(json);
                if (!"password".equals(getString(json, "kind"))) {
                    throw new IllegalStateException("kind bukan password");
                }
                byte[] key = deriveJce(pw.toCharArray(), unb64(getString(json, "salt")),
                        getString(json, "algo"), (int) getLong(json, "iterations"));
                String pt = decryptEnvelope(json, key);
                System.out.println("PLAINTEXT=" + pt);
                System.out.println("SHA256-OK");
                break;
            }
            case "verify-session": {
                String json = Files.readString(file, StandardCharsets.UTF_8);
                checkMagic(json);
                if (!"session".equals(getString(json, "kind"))) {
                    throw new IllegalStateException("kind bukan session");
                }
                String pt = decryptEnvelope(json, fixedSessionKey());
                System.out.println("PLAINTEXT=" + pt);
                System.out.println("SHA256-OK");
                break;
            }
            default:
                System.err.println("mode tidak dikenal: " + mode);
                System.exit(2);
        }
    }
}
