import java.util.*;

public class Affine_cipher {
        private static int mod(int x, int m) {
                int r = x % m;
                return r < 0 ? r + m : r;
        }

        private static int gcd(int a, int b) {
                a = Math.abs(a);
                b = Math.abs(b);
                while (b != 0) {
                        int t = a % b;
                        a = b;
                        b = t;
                }
                return a;
        }

        private static int modInverse(int a, int m) {
                a = mod(a, m);
                for (int i = 1; i < m; i++) {
                        if (mod(a * i, m) == 1) return i;
                }
                return -1;
        }

        public static String encryption(String plain_text, int a, int b) {
                if (gcd(a, 26) != 1) {
                        throw new IllegalArgumentException("Key 'a' must be coprime with 26");
                }
                StringBuilder cipher_text = new StringBuilder();
                for (int i = 0; i < plain_text.length(); i++) {
                        char ch = plain_text.charAt(i);
                        if (ch >= 'A' && ch <= 'Z') {
                                ch = (char) (ch - 'A' + 'a');
                        }
                        if (ch >= 'a' && ch <= 'z') {
                                int x = ch - 'a';
                                int s = mod((a * x) + b, 26);
                                cipher_text.append((char) (s + 'a'));
                        } else {
                                cipher_text.append(ch);
                        }
                }
                return cipher_text.toString();
        }

        public static String decryption(String cipher_text, int a, int b){
                if (gcd(a, 26) != 1) {
                        throw new IllegalArgumentException("Key 'a' must be coprime with 26");
                }
                int inv = modInverse(a, 26);
                if (inv == -1) {
                        throw new IllegalArgumentException("No modular inverse for key 'a' under mod 26");
                }

                StringBuilder plain_text = new StringBuilder();
                for (int i = 0; i < cipher_text.length(); i++) {
                        char ch = cipher_text.charAt(i);
                        if (ch >= 'A' && ch <= 'Z') {
                                ch = (char) (ch - 'A' + 'a');
                        }
                        if (ch >= 'a' && ch <= 'z') {
                                int y = ch - 'a';
                                int s = mod(inv * (y - b), 26);
                                plain_text.append((char) (s + 'a'));
                        } else {
                                plain_text.append(ch);
                        }
                }
                return plain_text.toString();
        }

        public static String encryption(String plain_text) {
                return encryption(plain_text, 11, 5);
        }

        public static String decryption(String cipher_text){
                return decryption(cipher_text, 11, 5);
        }

        public static void main(String[] args) {
                Scanner in = new Scanner(System.in);
                System.err.print("Enter a plain text : ");
                String plain_text = in.next();
                String cipher = encryption(plain_text);
                System.out.println("Cipher text : " + cipher);
                System.err.println("plain text : " + decryption(cipher));
                in.close();
        }
}