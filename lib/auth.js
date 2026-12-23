import { betterAuth } from "better-auth";
import { mongodbAdapter } from "better-auth/adapters/mongodb";
import { jwt } from "better-auth/plugins";
import { db, client } from "./db.js";

const isProd =
  process.env.NODE_ENV === "production" || process.env.VERCEL === "1";

const trustedOrigins = [
  "http://localhost:3000",
  ...(process.env.CLIENT_URL ? [process.env.CLIENT_URL.trim()] : []),
  ...(process.env.TRUSTED_ORIGINS
    ? process.env.TRUSTED_ORIGINS.split(",").map((url) => url.trim())
    : []),
].filter(Boolean);

export const auth = betterAuth({
  database: mongodbAdapter(db, { client }),
  secret: process.env.BETTER_AUTH_SECRET,
  baseURL:
    process.env.BASE_URL ||
    process.env.BETTER_AUTH_URL ||
    "http://localhost:5000",
  trustedOrigins,
  emailAndPassword: {
    enabled: true,
    minPasswordLength: 6,
  },
  socialProviders: {
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    },
  },
  user: {
    additionalFields: {
      role: {
        type: "string",
        required: false,
        defaultValue: "user",
        input: true,
      },
      location: {
        type: "string",
        required: false,
        defaultValue: "Dhaka",
        input: true,
      },
      sellerStatus: {
        type: "string",
        required: false,
        defaultValue: "none",
        input: false,
      },
    },
  },
  databaseHooks: {
    user: {
      create: {
        before: async (user) => {
          if (user.role === "seller") {
            return {
              data: {
                ...user,
                sellerStatus: "pending",
              },
            };
          }
          return { data: user };
        },
      },
    },
  },
  advanced: {
    defaultCookieAttributes: {
      sameSite: isProd ? "none" : "lax",
      secure: isProd,
    },
  },
  plugins: [
    jwt({
      jwks: {
        keyPairConfig: {
          alg: "EdDSA",
        },
      },
      jwt: {
        expirationTime: "7d",
        definePayload: ({ user }) => ({
          id: user.id,
          email: user.email,
          name: user.name,
          role: user.role || "user",
          sellerStatus: user.sellerStatus || "none",
        }),
      },
    }),
  ],
});