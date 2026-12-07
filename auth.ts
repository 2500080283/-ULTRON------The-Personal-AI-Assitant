import NextAuth from "next-auth";
import Google from "next-auth/providers/google";
import { encryptText } from "@/lib/crypto";
import { BASE_GOOGLE_SCOPES } from "@/lib/google-scopes";
import { kvSet, recordActionLog } from "@/lib/integrations/memory";

export function isGoogleAuthConfigured(): boolean {
  return Boolean(
    process.env.GOOGLE_CLIENT_ID?.trim() &&
      process.env.GOOGLE_CLIENT_SECRET?.trim() &&
      process.env.AUTH_SECRET?.trim() &&
      process.env.ALLOWED_EMAIL?.trim(),
  );
}

export const { handlers, auth, signIn, signOut } = NextAuth({
  secret: process.env.AUTH_SECRET?.trim() || "ultron-demo-mode-fallback-secret-32chars",
  trustHost: true,
  providers: [
    Google({
      clientId: process.env.GOOGLE_CLIENT_ID?.trim() || "demo-google-client-id",
      clientSecret: process.env.GOOGLE_CLIENT_SECRET?.trim() || "demo-google-client-secret",
      authorization: {
        params: {
          scope: BASE_GOOGLE_SCOPES,
          access_type: "offline",
          prompt: "consent",
        },
      },
    }),
  ],
  session: { strategy: "jwt" },
  callbacks: {
    async signIn({ user, profile }) {
      const allowed = process.env.ALLOWED_EMAIL?.trim().toLowerCase();
      if (!allowed) return false;
      const email = (user.email ?? (profile?.email as string | undefined) ?? "").trim().toLowerCase();
      const verified = profile?.email_verified !== false;
      if (!email || !verified || email !== allowed) {
        await recordActionLog("auth_sign_in_blocked", { email: email || "unknown" }, "Blocked unauthorized email", false).catch(() => {});
        return false;
      }
      return true;
    },
    async jwt({ token, account }) {
      if (account?.provider === "google") {
        if (account.refresh_token) {
          const encrypted = encryptText(account.refresh_token);
          token.refreshTokenEnc = encrypted;
          await kvSet("google_refresh_token", { encrypted, scope: account.scope ?? BASE_GOOGLE_SCOPES }).catch(() => {});
        }
        if (account.access_token) {
          token.accessTokenEnc = encryptText(account.access_token);
          token.accessTokenExpiresAt = account.expires_at ? account.expires_at * 1000 : Date.now() + 3500_000;
        }
        if (account.scope) {
          token.scope = account.scope;
        }
      }
      return token;
    },
    async session({ session, token }) {
      if (session.user) {
        session.user.email = token.email ?? session.user.email;
        session.user.image = typeof token.picture === "string" ? token.picture : session.user.image;
      }
      (session as unknown as Record<string, unknown>).scope = token.scope;
      return session;
    },
  },
});
