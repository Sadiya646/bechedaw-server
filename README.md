---

### 2. Server `README.md` (`bechedaw-server/README.md`)

```markdown
# LoopMart (Bechedaw.com) — Server

The REST API backend for **LoopMart (Bechedaw.com)**, built with Node.js, Express.js, and MongoDB. It handles authentication verification, role-based access control, listings moderation, order/payment workflows with SSLCommerz, dashboard analytics, and the Google Gemini AI assistant.

## Live API
- **API Base URL:** `https://your-backend-url.vercel.app` (replace with your deployed server URL)

## Key Features
- **Authentication & Authorization:** Better Auth JWT verification and role-based middleware for `admin`, `seller`, and `user`.
- **Listings & Categories API:** CRUD operations, admin approval workflow, search, filtering, and pagination via MongoDB queries.
- **Orders & Payments:** Buyer/seller order tracking, status updates (`pending`, `confirmed`, `shipped`, `delivered`, `cancelled`), and SSLCommerz payment verification.
- **Admin Controls & Analytics:** User block/unblock (with auto force-logout), role promotion to seller, review/listing moderation, and MongoDB aggregation pipelines for analytics.
- **Wishlist & Reviews:** Per-user wishlist endpoints and verified review submission for delivered orders.
- **AI Assistant:** Server-side endpoint powered by Google Gemini API.

## Tech Stack & npm Packages
- **Runtime & Server:** `express`, `cors`, `dotenv`
- **Database:** `mongodb` (or `mongoose`, depending on your `package.json`)
- **Authentication & Security:** `better-auth`, `jsonwebtoken` (if used)
- **AI & Payments:** `@google/genai` (or `@google/generative-ai`), `sslcommerz-lts` (or custom HTTP calls)
- **Dev Tools:** `nodemon`

## Getting Started (Local)
```bash
npm install
npm run dev
