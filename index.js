import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { ObjectId } from "mongodb";
import { toNodeHandler } from "better-auth/node";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { GoogleGenAI } from "@google/genai";
import { connectDB, db } from "./lib/db.js";
import { auth } from "./lib/auth.js";
import SSLCommerzPayment from "sslcommerz-lts";

dotenv.config();

const store_id = process.env.SSLCOMMERZ_STORE_ID;
const store_passwd = process.env.SSLCOMMERZ_STORE_PASS;
const is_live = process.env.SSLCOMMERZ_IS_LIVE === "true"; // false for sandbox

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

const app = express();
const PORT = process.env.PORT || 5000;

app.use(
  cors({
    origin: ["http://localhost:3000", process.env.CLIENT_URL].filter(Boolean),
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "x-user-id"],
  })
);

// Ensure MongoDB is connected on every request (for Vercel serverless cold starts)
app.use(async (_req, _res, next) => {
  try {
    await connectDB();
    next();
  } catch (err) {
    console.error("DB connection middleware error:", err);
    next(err);
  }
});

// Block login if user account is marked isBlocked: true
app.post("/api/auth/sign-in/email", express.json(), async (req, res, next) => {
  try {
    const email = req.body?.email?.trim()?.toLowerCase();
    if (email) {
      const user = await db.collection("user").findOne({ email });
      if (user?.isBlocked) {
        return res.status(403).json({
          message: "Your account has been blocked by admin.",
          error: "Your account has been blocked by admin.",
        });
      }
    }
    next();
  } catch (err) {
    console.error("Login block check error:", err);
    next();
  }
});

// BetterAuth handler (MUST be before express.json())
app.all("/api/auth/*splat", toNodeHandler(auth));

app.use(express.json());

// ================= CHALLENGE 3: JWT & RBAC MIDDLEWARE =================
const SERVER_URL =
  process.env.BASE_URL ||
  process.env.BETTER_AUTH_URL ||
  `http://localhost:${PORT}`;
const JWKS = createRemoteJWKSet(new URL(`${SERVER_URL}/api/auth/jwks`));

const getUserCollection = () => db.collection("user");

// Helper: Check if a user is blocked by admin
async function isUserBlocked(userId) {
  if (!userId) return false;
  const userFilter = ObjectId.isValid(userId)
    ? { _id: new ObjectId(userId) }
    : { id: userId };

  const user = await getUserCollection().findOne(userFilter);
  return Boolean(user?.isBlocked || user?.isBanned);
}

// Strict BetterAuth JWT Verification Middleware
async function verifyJWT(req, res, next) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ error: "Unauthorized: Missing Bearer token" });
    }

    const token = authHeader.split(" ")[1];
    const { payload } = await jwtVerify(token, JWKS);

    const userId = payload.id || payload.sub;
    if (!userId) {
      return res.status(401).json({ error: "Unauthorized: Invalid token payload" });
    }

    if (await isUserBlocked(userId)) {
      return res.status(403).json({ error: "Your account has been suspended by admin." });
    }

    req.user = {
      id: String(userId),
      email: payload.email || "",
      name: payload.name || "User",
      role: payload.role || "user",
      sellerStatus: payload.sellerStatus || "none",
    };

    next();
  } catch (err) {
    console.error("JWT Verification Error:", err.message);
    return res.status(401).json({ error: "Unauthorized: Invalid or expired token" });
  }
}

// Hybrid Auth Middleware: Verifies BetterAuth JWT first, then falls back to session cookie / x-user-id
async function verifyAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || "";
    const bearerToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7).trim()
      : null;

    // 1. Try BetterAuth JWT verification first
    if (bearerToken) {
      try {
        const { payload } = await jwtVerify(bearerToken, JWKS);
        const jwtUserId = payload.id || payload.sub;
        if (jwtUserId) {
          if (await isUserBlocked(jwtUserId)) {
            return res.status(403).json({ error: "Your account has been suspended by admin." });
          }
          req.user = {
            id: String(jwtUserId),
            name: payload.name || "User",
            email: payload.email || "",
            role: payload.role || "user",
            sellerStatus: payload.sellerStatus || "none",
          };
          return next();
        }
      } catch {
        // Not a JWT; fall through to BetterAuth DB session lookup below
      }
    }

    // 2. Fallback: look up BetterAuth session token in MongoDB `session` collection
    let sessionDoc = null;
    if (bearerToken) {
      sessionDoc = await db.collection("session").findOne({ token: bearerToken });
    }

    if (!sessionDoc && req.headers.cookie) {
      const match = req.headers.cookie.match(/better-auth\.session_token=([^;]+)/);
      if (match?.[1]) {
        const rawToken = decodeURIComponent(match[1]).split(".")[0];
        sessionDoc = await db.collection("session").findOne({ token: rawToken });
      }
    }

    let userId = sessionDoc?.userId ? String(sessionDoc.userId) : null;

    // Transitional fallback header for testing
    if (!userId && req.headers["x-user-id"]) {
      userId = String(req.headers["x-user-id"]);
    }

    if (!userId) {
      return res.status(401).json({ error: "Unauthorized: Please login first." });
    }

    const userFilter = ObjectId.isValid(userId)
      ? { $or: [{ _id: new ObjectId(userId) }, { id: userId }] }
      : { $or: [{ _id: userId }, { id: userId }] };

    const user = await getUserCollection().findOne(userFilter);
    if (!user) {
      return res.status(401).json({ error: "Unauthorized: User not found." });
    }

    if (user.isBlocked || user.isBanned) {
      return res.status(403).json({ error: "Your account has been suspended by admin." });
    }

    req.user = {
      id: String(user.id || user._id),
      name: user.name || "User",
      email: user.email || "",
      role: user.role || "user",
      sellerStatus: user.sellerStatus || "none",
    };

    next();
  } catch (err) {
    console.error("verifyAuth error:", err);
    res.status(401).json({ error: "Unauthorized: Invalid session." });
  }
}

function verifyAdmin(req, res, next) {
  if (!req.user || req.user.role !== "admin") {
    return res.status(403).json({ error: "Forbidden: Admin access only." });
  }
  next();
}

function verifyApprovedSeller(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: "Unauthorized." });
  }
  if (req.user.role === "admin") return next();
  if (req.user.role !== "seller" || req.user.sellerStatus !== "approved") {
    return res.status(403).json({
      error: "Forbidden: Only approved sellers can perform this action.",
    });
  }
  next();
}

// ================= HEALTH CHECK =================
app.get("/", (_req, res) => {
  res.json({ status: "ok", message: "LoopMart API running" });
});

// ================= CHALLENGE 1: AI ASSISTANT =================
app.post("/api/ai/chat", async (req, res) => {
  try {
    const { message } = req.body;
    if (!message || !message.trim()) {
      return res.status(400).json({ error: "Message is required." });
    }

    if (!process.env.GEMINI_API_KEY) {
      return res
        .status(500)
        .json({ error: "GEMINI_API_KEY is missing in server .env" });
    }

    const [listings, categories] = await Promise.all([
      db
        .collection("listings")
        .find({ status: { $in: ["approved", "active"] } })
        .project({
          title: 1,
          price: 1,
          category: 1,
          condition: 1,
          location: 1,
          status: 1,
        })
        .sort({ createdAt: -1 })
        .limit(40)
        .toArray(),
      db.collection("categories").find().project({ name: 1, slug: 1 }).toArray(),
    ]);

    const systemPrompt = `
You are "Maya", a helpful, friendly AI shopping assistant for LoopMart.com (a community buy & sell marketplace for pre-owned goods in Bangladesh).

RULES:
- Recommend ONLY listings from the REAL PLATFORM DATA below. Never invent listings, prices, or availability.
- Prices are in BDT (৳).
- When a user asks for a product or its link (e.g., highest price, lowest price, cheapest, or a specific item), ALWAYS include the clickable link in this exact Markdown format: [Product Title](/listings/LISTING_ID) using the listing's exact _id field.
- Answer FAQs about buying, selling, SSLCommerz payments, seller approval, and reviews clearly and concisely.
- Reply in the same language the user uses (English or Bangla/Banglish).

CATEGORIES:
${JSON.stringify(categories)}

AVAILABLE LISTINGS:
${JSON.stringify(listings)}
`;

    const response = await ai.models.generateContent({
      model: "gemini-2.5-flash",
      contents: `${systemPrompt}\n\nUser Question: ${message.trim()}`,
    });

    res.json({
      reply: response.text || "Sorry, I couldn't generate a response.",
    });
  } catch (err) {
    console.error("AI Assistant error:", err);
    res
      .status(500)
      .json({ error: "AI Assistant failed to respond. Please try again." });
  }
});

// ================= CATEGORIES (REAL-TIME COUNT) =================
app.get("/api/categories", async (_req, res) => {
  try {
    const [categories, countsAgg] = await Promise.all([
      db.collection("categories").find().toArray(),
      db
        .collection("listings")
        .aggregate([
          { $match: { status: { $in: ["approved", "active"] } } },
          {
            $group: {
              _id: { $toLower: { $ifNull: ["$category", ""] } },
              count: { $sum: 1 },
            },
          },
        ])
        .toArray(),
    ]);

    const countMap = new Map(countsAgg.map((c) => [c._id, c.count]));

    const enriched = categories.map((cat) => {
      const slugKey = (cat.slug || "").toLowerCase();
      const nameKey = (cat.name || "").toLowerCase();
      const idKey = String(cat._id || "").toLowerCase();
      const realCount =
        countMap.get(slugKey) ||
        countMap.get(nameKey) ||
        countMap.get(idKey) ||
        0;

      return {
        ...cat,
        listingCount: realCount,
      };
    });

    res.json(enriched);
  } catch (err) {
    console.error("GET /api/categories error:", err);
    res.status(500).json({ error: "Failed to fetch categories" });
  }
});

// ================= LISTINGS (SEARCH / FILTER / SORT / PAGINATION) =================
app.get("/api/listings", async (req, res) => {
  try {
    const {
      search = "",
      category = "",
      condition = "",
      location = "",
      minPrice = "",
      maxPrice = "",
      sort = "newest",
      page = 1,
      limit = 6,
      includeAll = "false",
    } = req.query;

    const query =
      includeAll === "true"
        ? { status: { $ne: "deleted" } }
        : { status: { $in: ["approved", "active"] } };

    if (search.trim()) {
      query.$or = [
        { title: { $regex: search.trim(), $options: "i" } },
        { description: { $regex: search.trim(), $options: "i" } },
        { location: { $regex: search.trim(), $options: "i" } },
      ];
    }

    if (category && category !== "all") {
      query.category = { $regex: new RegExp(`^${category.trim()}$`, "i") };
    }

    if (condition && condition !== "all") {
      query.condition = { $regex: new RegExp(`^${condition.trim()}$`, "i") };
    }

    if (location && location !== "all") {
      query.location = { $regex: location.trim(), $options: "i" };
    }

    if (minPrice !== "" || maxPrice !== "") {
      query.price = {};
      if (minPrice !== "" && !Number.isNaN(Number(minPrice))) {
        query.price.$gte = Number(minPrice);
      }
      if (maxPrice !== "" && !Number.isNaN(Number(maxPrice))) {
        query.price.$lte = Number(maxPrice);
      }
      if (Object.keys(query.price).length === 0) delete query.price;
    }

    let sortOption = { createdAt: -1 };
    if (sort === "price_asc") sortOption = { price: 1 };
    if (sort === "price_desc") sortOption = { price: -1 };
    if (sort === "popular") sortOption = { views: -1, createdAt: -1 };

    const pageNum = Math.max(1, parseInt(page, 10) || 1);
    const limitNum = Math.max(1, parseInt(limit, 10) || 6);
    const skip = (pageNum - 1) * limitNum;

    const [items, totalCount] = await Promise.all([
      db
        .collection("listings")
        .find(query)
        .sort(sortOption)
        .skip(skip)
        .limit(limitNum)
        .toArray(),
      db.collection("listings").countDocuments(query),
    ]);

    res.json({
      items,
      total: totalCount,
      page: pageNum,
      totalPages: Math.max(1, Math.ceil(totalCount / limitNum)),
    });
  } catch (err) {
    console.error("Error fetching listings:", err);
    res.status(500).json({ error: "Failed to fetch listings" });
  }
});

app.get("/api/listings/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };

    const listing = await db.collection("listings").findOne(filter);
    if (!listing) {
      return res.status(404).json({ error: "Listing not found" });
    }

    // Increment view count by 1 in MongoDB
    await db.collection("listings").updateOne(filter, { $inc: { views: 1 } });

    res.json({ ...listing, views: (listing.views || 0) + 1 });
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch listing" });
  }
});

app.post("/api/listings", verifyAuth, verifyApprovedSeller, async (req, res) => {
  try {
    const body = req.body;
    const newListing = {
      title: body.title,
      description: body.description,
      price: Number(body.price),
      category: body.category,
      condition: body.condition || "Used",
      location: body.location,
      images: body.images || [],
      sellerId: req.user.id,
      sellerName: req.user.name || body.sellerName || "Seller",
      status: req.user.role === "admin" ? "approved" : "pending",
      createdAt: new Date(),
    };

    const result = await db.collection("listings").insertOne(newListing);
    res.status(201).json({ _id: result.insertedId, ...newListing });
  } catch (err) {
    console.error("POST /api/listings error:", err);
    res.status(500).json({ error: err.message || "Failed to create listing" });
  }
});

app.get("/api/seller/listings/:sellerId", async (req, res) => {
  try {
    const { sellerId } = req.params;
    const items = await db
      .collection("listings")
      .find({ sellerId, status: { $ne: "deleted" } })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(items);
  } catch (err) {
    console.error("GET /api/seller/listings error:", err);
    res.status(500).json({ error: "Failed to fetch seller listings" });
  }
});

app.patch("/api/listings/:id", verifyAuth, verifyApprovedSeller, async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };

    const existingListing = await db.collection("listings").findOne(filter);
    if (!existingListing) {
      return res.status(404).json({ error: "Listing not found" });
    }

    if (req.user.role !== "admin" && existingListing.sellerId !== req.user.id) {
      return res.status(403).json({
        error: "You can only edit your own listings.",
      });
    }

    const updateFields = {};
    if (req.body.status) updateFields.status = req.body.status;
    if (req.body.title) updateFields.title = req.body.title;
    if (req.body.price !== undefined) updateFields.price = Number(req.body.price);
    if (req.body.description) updateFields.description = req.body.description;
    if (req.body.condition) updateFields.condition = req.body.condition;
    if (req.body.location) updateFields.location = req.body.location;

    await db.collection("listings").updateOne(filter, { $set: updateFields });
    res.json({ success: true, ...updateFields });
  } catch (err) {
    console.error("PATCH /api/listings error:", err);
    res.status(500).json({ error: "Failed to update listing" });
  }
});

app.delete("/api/listings/:id", verifyAuth, verifyApprovedSeller, async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };

    const existingListing = await db.collection("listings").findOne(filter);
    if (!existingListing) {
      return res.status(404).json({ error: "Listing not found" });
    }

    if (req.user.role !== "admin" && existingListing.sellerId !== req.user.id) {
      return res.status(403).json({ error: "You can only delete your own listings." });
    }

    await db.collection("listings").deleteOne(filter);
    res.json({ success: true, message: "Listing deleted" });
  } catch (err) {
    console.error("DELETE /api/listings error:", err);
    res.status(500).json({ error: "Failed to delete listing" });
  }
});

// ================= ORDERS =================
app.post("/api/orders", verifyAuth, async (req, res) => {
  try {
    const body = req.body;
    if (!body.listingId || !body.shippingAddress) {
      return res.status(400).json({ error: "Missing required fields" });
    }

    let verifiedListing = null;
    if (ObjectId.isValid(body.listingId)) {
      verifiedListing = await db
        .collection("listings")
        .findOne({ _id: new ObjectId(body.listingId) });

      if (verifiedListing && String(verifiedListing.sellerId) === req.user.id) {
        return res.status(403).json({
          error: "You cannot buy your own listing.",
        });
      }
    }

    const newOrder = {
      listingId: body.listingId,
      listingTitle: verifiedListing?.title || body.listingTitle,
      listingImage: verifiedListing?.images?.[0] || body.listingImage || "",
      price: Number(verifiedListing?.price ?? body.price),
      sellerId: verifiedListing?.sellerId || body.sellerId,
      sellerName: verifiedListing?.sellerName || body.sellerName || "Seller",
      buyerId: req.user.id,
      buyerName: req.user.name || body.buyerName || "Buyer",
      buyerPhone: body.buyerPhone,
      shippingAddress: body.shippingAddress,
      paymentMethod: body.paymentMethod || "Cash on Delivery",
      status: "pending",
      createdAt: new Date(),
    };

    const result = await db.collection("orders").insertOne(newOrder);
    res.status(201).json({ _id: result.insertedId, ...newOrder });
  } catch (err) {
    console.error("POST /api/orders error:", err);
    res.status(500).json({ error: "Failed to place order" });
  }
});

app.get("/api/orders/buyer/:buyerId", verifyAuth, async (req, res) => {
  try {
    const { buyerId } = req.params;
    if (req.user.role !== "admin" && req.user.id !== buyerId) {
      return res.status(403).json({ error: "Forbidden." });
    }
    const orders = await db
      .collection("orders")
      .find({ buyerId })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(orders);
  } catch (err) {
    console.error("GET /api/orders/buyer error:", err);
    res.status(500).json({ error: "Failed to fetch buyer orders" });
  }
});

app.get("/api/orders/seller/:sellerId", verifyAuth, async (req, res) => {
  try {
    const { sellerId } = req.params;
    if (req.user.role !== "admin" && req.user.id !== sellerId) {
      return res.status(403).json({ error: "Forbidden." });
    }
    const orders = await db
      .collection("orders")
      .find({ sellerId })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(orders);
  } catch (err) {
    console.error("GET /api/orders/seller error:", err);
    res.status(500).json({ error: "Failed to fetch seller orders" });
  }
});

app.patch("/api/orders/:id", verifyAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    const allowedStatuses = ["pending", "confirmed", "shipped", "delivered", "cancelled"];

    if (!allowedStatuses.includes(status)) {
      return res.status(400).json({ error: "Invalid order status." });
    }

    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const existingOrder = await db.collection("orders").findOne(filter);

    if (!existingOrder) {
      return res.status(404).json({ error: "Order not found." });
    }

    if (req.user.role !== "admin" && existingOrder.sellerId !== req.user.id) {
      return res.status(403).json({
        error: "You can only update orders for your own listings.",
      });
    }

    await db.collection("orders").updateOne(filter, { $set: { status, updatedAt: new Date() } });
    res.json({ success: true, status });
  } catch (err) {
    console.error("PATCH /api/orders error:", err);
    res.status(500).json({ error: "Failed to update order status" });
  }
});

app.patch("/api/orders/:id/status", verifyAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    const allowed = ["pending", "confirmed", "shipped", "delivered", "cancelled", "refunded"];
    if (!allowed.includes(status)) {
      return res.status(400).json({ error: "Invalid order status." });
    }

    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const order = await db.collection("orders").findOne(filter);
    if (!order) {
      return res.status(404).json({ error: "Order not found." });
    }

    if (status === "shipped" && req.user.role !== "admin" && order.sellerId !== req.user.id) {
      return res.status(403).json({ error: "Only the seller or admin can mark an order as shipped." });
    }
    if (status === "delivered" && req.user.role !== "admin" && order.buyerId !== req.user.id) {
      return res.status(403).json({ error: "Only the buyer or admin can mark an order as delivered." });
    }
    if (status === "delivered" && order.status !== "shipped") {
      return res.status(400).json({
        error: "Order must be shipped by the seller before it can be marked as delivered.",
      });
    }

    await db.collection("orders").updateOne(filter, {
      $set: { status, updatedAt: new Date() },
    });

    res.json({ success: true, status });
  } catch (err) {
    console.error("PATCH /api/orders/:id/status error:", err);
    res.status(500).json({ error: "Failed to update order status." });
  }
});

app.patch("/api/orders/:id/cancel", verifyAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const order = await db.collection("orders").findOne(filter);

    if (!order) {
      return res.status(404).json({ error: "Order not found." });
    }

    if (req.user.role !== "admin" && order.buyerId !== req.user.id) {
      return res.status(403).json({ error: "You can only cancel your own orders." });
    }

    if (order.status !== "pending") {
      return res.status(400).json({
        error: "Only pending orders can be cancelled.",
      });
    }

    await db
      .collection("orders")
      .updateOne(filter, { $set: { status: "cancelled", updatedAt: new Date() } });

    res.json({ success: true, status: "cancelled" });
  } catch (err) {
    console.error("PATCH /api/orders/:id/cancel error:", err);
    res.status(500).json({ error: "Failed to cancel order." });
  }
});

// ================= WISHLIST =================
app.post("/api/wishlist/toggle", async (req, res) => {
  try {
    const { userId, listingId, title, price, image, location, condition } = req.body;
    if (!userId || !listingId) {
      return res.status(400).json({ error: "userId and listingId are required" });
    }

    const existing = await db.collection("wishlists").findOne({ userId, listingId });

    if (existing) {
      await db.collection("wishlists").deleteOne({ _id: existing._id });
      return res.json({ saved: false, message: "Removed from wishlist" });
    }

    const newItem = {
      userId,
      listingId,
      title: title || "Untitled Product",
      price: Number(price || 0),
      image: image || "",
      location: location || "",
      condition: condition || "",
      createdAt: new Date(),
    };

    await db.collection("wishlists").insertOne(newItem);
    res.status(201).json({ saved: true, message: "Saved to wishlist", item: newItem });
  } catch (err) {
    console.error("POST /api/wishlist/toggle error:", err);
    res.status(500).json({ error: "Failed to update wishlist" });
  }
});

app.get("/api/wishlist/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const items = await db
      .collection("wishlists")
      .find({ userId })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(items);
  } catch (err) {
    console.error("GET /api/wishlist error:", err);
    res.status(500).json({ error: "Failed to fetch wishlist" });
  }
});

app.get("/api/wishlist/:userId/:listingId", async (req, res) => {
  try {
    const { userId, listingId } = req.params;
    const existing = await db.collection("wishlists").findOne({ userId, listingId });
    res.json({ saved: !!existing });
  } catch (err) {
    console.error("GET /api/wishlist/check error:", err);
    res.status(500).json({ error: "Failed to check wishlist" });
  }
});

// ================= SELLER APPLICATIONS & PROFILES =================
app.post("/api/seller/apply", verifyAuth, async (req, res) => {
  try {
    const { shopName, phone, address, nid, bio } = req.body;
    const userId = req.user.id;

    if (!shopName || !phone || !address) {
      return res.status(400).json({
        error: "Shop name, phone, and address are required.",
      });
    }

    const existing = await db.collection("sellerApplications").findOne({ userId });
    if (existing && existing.status === "pending") {
      return res.status(409).json({
        error: "You already have a pending seller application.",
      });
    }

    const application = {
      userId,
      userName: req.user.name || "User",
      userEmail: req.user.email || "",
      shopName: shopName.trim(),
      phone: phone.trim(),
      address: address.trim(),
      nid: nid?.trim() || "",
      bio: bio?.trim() || "",
      status: "pending",
      createdAt: new Date(),
    };

    await db.collection("sellerApplications").insertOne(application);

    const userFilter = ObjectId.isValid(userId)
      ? { _id: new ObjectId(userId) }
      : { id: userId };
    await db
      .collection("user")
      .updateOne(userFilter, { $set: { sellerStatus: "pending" } });

    res.status(201).json({
      success: true,
      message: "Application submitted! Waiting for admin approval.",
      application,
    });
  } catch (err) {
    console.error("POST /api/seller/apply error:", err);
    res.status(500).json({ error: "Failed to submit seller application." });
  }
});

app.get("/api/seller/status/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const application = await db
      .collection("sellerApplications")
      .findOne({ userId }, { sort: { createdAt: -1 } });

    if (!application) {
      return res.json({ status: "none", application: null });
    }

    res.json({ status: application.status, application });
  } catch (err) {
    console.error("GET /api/seller/status error:", err);
    res.status(500).json({ error: "Failed to check seller status." });
  }
});

app.get("/api/seller/profile/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const userFilter = ObjectId.isValid(userId)
      ? { _id: new ObjectId(userId) }
      : { id: userId };

    const user = await db.collection("user").findOne(userFilter);
    const application = await db
      .collection("sellerApplications")
      .findOne({ userId }, { sort: { createdAt: -1 } });

    res.json({
      name: user?.name || application?.userName || "",
      email: user?.email || application?.userEmail || "",
      shopName: user?.shopName || application?.shopName || "",
      phone: user?.phone || application?.phone || "",
      address: user?.address || application?.address || "",
      bio: user?.bio || application?.bio || "",
      image: user?.image || "",
    });
  } catch (err) {
    console.error("GET /api/seller/profile error:", err);
    res.status(500).json({ error: "Failed to load seller profile." });
  }
});

app.patch("/api/seller/profile/:userId", verifyAuth, verifyApprovedSeller, async (req, res) => {
  try {
    const { userId } = req.params;
    if (req.user.role !== "admin" && req.user.id !== userId) {
      return res.status(403).json({ error: "You can only update your own profile." });
    }

    const { name, shopName, phone, address, bio, image } = req.body;
    const updateData = { updatedAt: new Date() };
    if (name !== undefined) updateData.name = name.trim();
    if (shopName !== undefined) updateData.shopName = shopName.trim();
    if (phone !== undefined) updateData.phone = phone.trim();
    if (address !== undefined) updateData.address = address.trim();
    if (bio !== undefined) updateData.bio = bio.trim();
    if (image !== undefined) updateData.image = image.trim();

    const userFilter = ObjectId.isValid(userId)
      ? { _id: new ObjectId(userId) }
      : { id: userId };

    await db.collection("user").updateOne(userFilter, { $set: updateData });

    await db.collection("sellerApplications").updateOne(
      { userId },
      {
        $set: {
          shopName: updateData.shopName,
          phone: updateData.phone,
          address: updateData.address,
          bio: updateData.bio,
        },
      }
    );

    res.json({
      success: true,
      message: "Profile updated successfully!",
      profile: updateData,
    });
  } catch (err) {
    console.error("PATCH /api/seller/profile error:", err);
    res.status(500).json({ error: "Failed to update seller profile." });
  }
});

// ================= USER PROFILE =================
app.get("/api/user/profile/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const userFilter = ObjectId.isValid(userId)
      ? { _id: new ObjectId(userId) }
      : { id: userId };

    const user = await db.collection("user").findOne(userFilter);
    res.json({
      name: user?.name || "",
      email: user?.email || "",
      phone: user?.phone || "",
      address: user?.address || "",
      image: user?.image || "",
    });
  } catch (err) {
    console.error("GET /api/user/profile error:", err);
    res.status(500).json({ error: "Failed to load profile." });
  }
});

app.patch("/api/user/profile/:userId", verifyAuth, async (req, res) => {
  try {
    const { userId } = req.params;
    if (req.user.role !== "admin" && req.user.id !== userId) {
      return res.status(403).json({ error: "You can only update your own profile." });
    }

    const { name, phone, address, image } = req.body;
    const updateData = { updatedAt: new Date() };
    if (typeof name === "string") updateData.name = name.trim();
    if (typeof phone === "string") updateData.phone = phone.trim();
    if (typeof address === "string") updateData.address = address.trim();
    if (typeof image === "string") updateData.image = image.trim();

    const userFilter = ObjectId.isValid(userId)
      ? { _id: new ObjectId(userId) }
      : { id: userId };

    const result = await db
      .collection("user")
      .updateOne(userFilter, { $set: updateData });

    if (result.matchedCount === 0) {
      return res.status(404).json({ error: "User not found." });
    }

    res.json({
      success: true,
      message: "Profile updated successfully!",
      profile: updateData,
    });
  } catch (err) {
    console.error("PATCH /api/user/profile error:", err);
    res.status(500).json({ error: "Failed to update profile." });
  }
});

// ================= ADMIN ROUTES =================
app.get("/api/admin/stats", verifyAuth, verifyAdmin, async (_req, res) => {
  try {
    const [totalUsers, totalSellers, totalListings, totalOrders, pendingApps] =
      await Promise.all([
        db.collection("user").countDocuments({}),
        db.collection("user").countDocuments({ role: "seller" }),
        db.collection("listings").countDocuments({}),
        db.collection("orders").countDocuments({}),
        db.collection("sellerApplications").countDocuments({ status: "pending" }),
      ]);

    res.json({
      totalUsers,
      totalSellers,
      totalListings,
      totalOrders,
      pendingApps,
    });
  } catch (err) {
    console.error("GET /api/admin/stats error:", err);
    res.status(500).json({ error: "Failed to load admin stats." });
  }
});

app.get("/api/admin/analytics", verifyAuth, verifyAdmin, async (_req, res) => {
  try {
    const [
      userRolesAgg,
      listingStatusAgg,
      popularCategoriesAgg,
      revenueAndOrdersAgg,
      monthlyTrendsAgg,
      sellerAppsAgg,
    ] = await Promise.all([
      db
        .collection("user")
        .aggregate([
          { $group: { _id: { $ifNull: ["$role", "user"] }, count: { $sum: 1 } } },
          { $sort: { count: -1 } },
        ])
        .toArray(),
      db
        .collection("listings")
        .aggregate([
          { $match: { status: { $ne: "deleted" } } },
          { $group: { _id: { $ifNull: ["$status", "active"] }, count: { $sum: 1 } } },
          { $sort: { count: -1 } },
        ])
        .toArray(),
      db
        .collection("listings")
        .aggregate([
          { $match: { status: { $ne: "deleted" } } },
          {
            $group: {
              _id: { $toLower: { $ifNull: ["$category", "other"] } },
              count: { $sum: 1 },
            },
          },
          { $sort: { count: -1 } },
          { $limit: 6 },
          { $project: { _id: 0, category: "$_id", count: 1 } },
        ])
        .toArray(),
      db
        .collection("orders")
        .aggregate([
          {
            $group: {
              _id: null,
              totalOrders: { $sum: 1 },
              totalRevenue: {
                $sum: {
                  $cond: [
                    { $ne: ["$status", "cancelled"] },
                    { $ifNull: ["$price", 0] },
                    0,
                  ],
                },
              },
              deliveredOrders: {
                $sum: { $cond: [{ $eq: ["$status", "delivered"] }, 1, 0] },
              },
            },
          },
        ])
        .toArray(),
      db
        .collection("orders")
        .aggregate([
          {
            $group: {
              _id: {
                year: { $year: { $ifNull: ["$createdAt", new Date()] } },
                month: { $month: { $ifNull: ["$createdAt", new Date()] } },
              },
              orders: { $sum: 1 },
              revenue: {
                $sum: {
                  $cond: [
                    { $ne: ["$status", "cancelled"] },
                    { $ifNull: ["$price", 0] },
                    0,
                  ],
                },
              },
            },
          },
          { $sort: { "_id.year": 1, "_id.month": 1 } },
          { $limit: 6 },
        ])
        .toArray(),
      db
        .collection("sellerApplications")
        .aggregate([
          { $group: { _id: { $ifNull: ["$status", "pending"] }, count: { $sum: 1 } } },
        ])
        .toArray(),
    ]);

    const roleMap = Object.fromEntries(userRolesAgg.map((r) => [r._id, r.count]));
    const totalUsers = userRolesAgg.reduce((acc, r) => acc + r.count, 0);
    const orderSummary = revenueAndOrdersAgg[0] || {
      totalOrders: 0,
      totalRevenue: 0,
      deliveredOrders: 0,
    };
    const appMap = Object.fromEntries(sellerAppsAgg.map((a) => [a._id, a.count]));

    const monthNames = [
      "Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    res.json({
      summary: {
        totalUsers,
        totalSellers: roleMap.seller || 0,
        totalBuyers: roleMap.user || 0,
        totalListings: listingStatusAgg.reduce((acc, l) => acc + l.count, 0),
        totalOrders: orderSummary.totalOrders,
        deliveredOrders: orderSummary.deliveredOrders,
        totalRevenue: orderSummary.totalRevenue,
        pendingSellerApps: appMap.pending || 0,
      },
      listingStatusDistribution: listingStatusAgg.map((item) => ({
        status: item._id,
        count: item.count,
      })),
      popularCategories: popularCategoriesAgg,
      monthlyTrends: monthlyTrendsAgg.map((m) => ({
        month: `${monthNames[(m._id.month || 1) - 1]} ${m._id.year}`,
        orders: m.orders,
        revenue: m.revenue,
      })),
      sellerApplicationStats: sellerAppsAgg.map((s) => ({
        status: s._id,
        count: s.count,
      })),
    });
  } catch (err) {
    console.error("GET /api/admin/analytics error:", err);
    res.status(500).json({ error: "Failed to load analytics data." });
  }
});

app.get("/api/admin/seller-applications", verifyAuth, verifyAdmin, async (_req, res) => {
  try {
    const [apps, pendingSellerUsers] = await Promise.all([
      db.collection("sellerApplications").find({}).sort({ createdAt: -1 }).toArray(),
      db
        .collection("user")
        .find({
          role: "seller",
          sellerStatus: { $nin: ["approved", "rejected"] },
        })
        .sort({ createdAt: -1 })
        .toArray(),
    ]);

    const existingUserIds = new Set(apps.map((a) => String(a.userId)));

    const directPendingSellers = pendingSellerUsers
      .filter((u) => !existingUserIds.has(String(u.id || u._id)))
      .map((u) => ({
        _id: `user_${u.id || u._id}`,
        userId: String(u.id || u._id),
        userName: u.name || "Seller",
        userEmail: u.email || "",
        businessName: u.shopName || u.name || "Direct Registered Seller",
        businessDescription:
          u.bio || `Registered directly as a seller from ${u.location || "Bangladesh"}.`,
        shopName: u.shopName || u.name || "",
        phone: u.phone || "",
        address: u.address || u.location || "",
        status: "pending",
        createdAt: u.createdAt || new Date(),
      }));

    res.json([...directPendingSellers, ...apps]);
  } catch (err) {
    console.error("GET /api/admin/seller-applications error:", err);
    res.status(500).json({ error: "Failed to load seller applications." });
  }
});

app.patch("/api/admin/seller-applications/:id", verifyAuth, verifyAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;

    if (!["approved", "rejected"].includes(status)) {
      return res.status(400).json({ error: "Invalid status." });
    }

    if (String(id).startsWith("user_")) {
      const userId = String(id).replace("user_", "");
      const userFilter = ObjectId.isValid(userId)
        ? { _id: new ObjectId(userId) }
        : { id: userId };

      const result = await db.collection("user").updateOne(userFilter, {
        $set: {
          role: "seller",
          sellerStatus: status,
          updatedAt: new Date(),
        },
      });

      if (result.matchedCount === 0) {
        return res.status(404).json({ error: "Seller user not found." });
      }
      return res.json({ success: true, status });
    }

    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const application = await db.collection("sellerApplications").findOne(filter);

    if (!application) {
      return res.status(404).json({ error: "Application not found." });
    }

    await db
      .collection("sellerApplications")
      .updateOne(filter, { $set: { status, reviewedAt: new Date() } });

    const userFilter = ObjectId.isValid(application.userId)
      ? { _id: new ObjectId(application.userId) }
      : { id: application.userId };

    if (status === "approved") {
      await db.collection("user").updateOne(userFilter, {
        $set: {
          role: "seller",
          sellerStatus: "approved",
          shopName: application.shopName,
          phone: application.phone,
          address: application.address,
          bio: application.bio || "",
        },
      });
    } else {
      await db.collection("user").updateOne(userFilter, {
        $set: { sellerStatus: "rejected" },
      });
    }

    res.json({ success: true, status });
  } catch (err) {
    console.error("PATCH /api/admin/seller-applications error:", err);
    res.status(500).json({ error: "Failed to update application." });
  }
});

app.get("/api/admin/users", verifyAuth, verifyAdmin, async (_req, res) => {
  try {
    const users = await db
      .collection("user")
      .find({})
      .sort({ createdAt: -1 })
      .toArray();
    res.json(users);
  } catch (err) {
    console.error("GET /api/admin/users error:", err);
    res.status(500).json({ error: "Failed to load users." });
  }
});

app.patch("/api/admin/users/:userId/role", verifyAuth, verifyAdmin, async (req, res) => {
  try {
    const { userId } = req.params;
    const { role } = req.body;

    if (!["user", "seller", "admin"].includes(role)) {
      return res.status(400).json({ error: "Invalid role." });
    }

    const userFilter = ObjectId.isValid(userId)
      ? { _id: new ObjectId(userId) }
      : { id: userId };

    await db.collection("user").updateOne(userFilter, { $set: { role } });
    res.json({ success: true, role });
  } catch (err) {
    console.error("PATCH /api/admin/users/:userId/role error:", err);
    res.status(500).json({ error: "Failed to update user role." });
  }
});

app.patch("/api/admin/users/:userId/block", verifyAuth, verifyAdmin, async (req, res) => {
  try {
    const { userId } = req.params;
    const { isBlocked } = req.body;

    const userFilter = ObjectId.isValid(userId)
      ? { $or: [{ _id: new ObjectId(userId) }, { id: userId }] }
      : { $or: [{ _id: userId }, { id: userId }] };

    const targetUser = await db.collection("user").findOne(userFilter);
    if (!targetUser) {
      return res.status(404).json({ error: "User not found." });
    }

    if (targetUser.role === "admin") {
      return res.status(400).json({ error: "Cannot block an admin account." });
    }

    await db.collection("user").updateOne(userFilter, {
      $set: {
        isBlocked: Boolean(isBlocked),
        updatedAt: new Date(),
      },
    });

    // Force-logout: Delete all active BetterAuth sessions when blocking
    if (isBlocked) {
      const targetIds = [
        String(targetUser._id),
        targetUser.id ? String(targetUser.id) : null,
      ].filter(Boolean);

      await db.collection("session").deleteMany({
        userId: { $in: targetIds },
      });
    }

    res.json({
      success: true,
      isBlocked: Boolean(isBlocked),
      message: isBlocked
        ? "User has been blocked and logged out."
        : "User has been unblocked.",
    });
  } catch (err) {
    console.error("PATCH /api/admin/users/:userId/block error:", err);
    res.status(500).json({ error: "Failed to update block status." });
  }
});

app.get("/api/admin/orders", verifyAuth, verifyAdmin, async (_req, res) => {
  try {
    const orders = await db
      .collection("orders")
      .find({})
      .sort({ createdAt: -1 })
      .toArray();
    res.json(orders);
  } catch (err) {
    console.error("GET /api/admin/orders error:", err);
    res.status(500).json({ error: "Failed to load orders." });
  }
});

app.patch("/api/admin/orders/:id/status", verifyAuth, verifyAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    const allowedStatuses = ["pending", "confirmed", "shipped", "delivered", "cancelled"];

    if (!allowedStatuses.includes(status)) {
      return res.status(400).json({ error: "Invalid order status." });
    }

    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const existingOrder = await db.collection("orders").findOne(filter);

    if (!existingOrder) {
      return res.status(404).json({ error: "Order not found." });
    }

    await db
      .collection("orders")
      .updateOne(filter, { $set: { status, updatedAt: new Date() } });

    res.json({ success: true, status });
  } catch (err) {
    console.error("PATCH /api/admin/orders/:id/status error:", err);
    res.status(500).json({ error: "Failed to update order status." });
  }
});

app.post("/api/admin/categories", verifyAuth, verifyAdmin, async (req, res) => {
  try {
    const { name, slug, icon, image, description } = req.body;

    if (!name || !name.trim()) {
      return res.status(400).json({ error: "Category name is required." });
    }

    const cleanSlug = (slug || name)
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/(^-|-$)/g, "");

    const existing = await db
      .collection("categories")
      .findOne({ $or: [{ slug: cleanSlug }, { name: name.trim() }] });

    if (existing) {
      return res.status(409).json({ error: "Category already exists." });
    }

    const newCategory = {
      name: name.trim(),
      slug: cleanSlug,
      icon: icon?.trim() || "📦",
      image: image?.trim() || "",
      description: description?.trim() || "",
      listingCount: 0,
      createdAt: new Date(),
    };

    const result = await db.collection("categories").insertOne(newCategory);
    res.status(201).json({ _id: result.insertedId, ...newCategory });
  } catch (err) {
    console.error("POST /api/admin/categories error:", err);
    res.status(500).json({ error: "Failed to create category." });
  }
});

app.patch("/api/admin/categories/:id", verifyAuth, verifyAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { name, slug, icon, image, description } = req.body;

    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const existing = await db.collection("categories").findOne(filter);
    if (!existing) {
      return res.status(404).json({ error: "Category not found." });
    }

    const updateData = { updatedAt: new Date() };
    if (typeof name === "string" && name.trim()) updateData.name = name.trim();
    if (typeof slug === "string" && slug.trim()) {
      updateData.slug = slug
        .toLowerCase()
        .trim()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/(^-|-$)/g, "");
    }
    if (typeof icon === "string") updateData.icon = icon.trim() || "📦";
    if (typeof image === "string") updateData.image = image.trim();
    if (typeof description === "string") updateData.description = description.trim();

    await db.collection("categories").updateOne(filter, { $set: updateData });
    res.json({ success: true, category: { ...existing, ...updateData } });
  } catch (err) {
    console.error("PATCH /api/admin/categories/:id error:", err);
    res.status(500).json({ error: "Failed to update category." });
  }
});

app.delete("/api/admin/categories/:id", verifyAuth, verifyAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };

    const category = await db.collection("categories").findOne(filter);
    if (!category) {
      return res.status(404).json({ error: "Category not found." });
    }

    // Prevent deletion if any non-deleted listing is attached (by slug, name, or id)
    const keys = [category.slug, category.name, String(category._id)].filter(Boolean);
    const attachedCount = await db.collection("listings").countDocuments({
      status: { $ne: "deleted" },
      category: {
        $in: keys.map(
          (k) => new RegExp(`^${k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "i")
        ),
      },
    });

    if (attachedCount > 0) {
      return res.status(409).json({
        error: `Cannot delete "${category.name}" because ${attachedCount} listing(s) are attached to it.`,
      });
    }

    await db.collection("categories").deleteOne(filter);
    res.json({ success: true, message: "Category deleted." });
  } catch (err) {
    console.error("DELETE /api/admin/categories/:id error:", err);
    res.status(500).json({ error: "Failed to delete category." });
  }
});

app.patch("/api/admin/listings/:id/status", verifyAuth, verifyAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { status, isFeatured } = req.body;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };

    const update = { updatedAt: new Date() };
    if (status && ["pending", "approved", "active", "rejected", "sold"].includes(status)) {
      update.status = status;
    }
    if (typeof isFeatured === "boolean") {
      update.isFeatured = isFeatured;
    }

    const result = await db.collection("listings").updateOne(filter, { $set: update });
    if (result.matchedCount === 0) {
      return res.status(404).json({ error: "Listing not found." });
    }
    res.json({ success: true, update });
  } catch (err) {
    console.error("PATCH /api/admin/listings/:id/status error:", err);
    res.status(500).json({ error: "Failed to update listing." });
  }
});

app.get("/api/admin/transactions", verifyAuth, verifyAdmin, async (_req, res) => {
  try {
    const transactions = await db
      .collection("payments")
      .find({})
      .sort({ createdAt: -1 })
      .toArray();
    res.json(transactions);
  } catch (err) {
    console.error("GET /api/admin/transactions error:", err);
    res.status(500).json({ error: "Failed to load transactions." });
  }
});

// ================= REVIEWS SYSTEM =================
app.post("/api/reviews", verifyAuth, async (req, res) => {
  try {
    const { orderId, rating, comment } = req.body;
    const reviewerId = req.user.id;

    if (!orderId || !rating) {
      return res.status(400).json({ error: "orderId and rating are required." });
    }

    const numericRating = Number(rating);
    if (Number.isNaN(numericRating) || numericRating < 1 || numericRating > 5) {
      return res.status(400).json({ error: "Rating must be between 1 and 5." });
    }

    const orderFilter = ObjectId.isValid(orderId)
      ? { _id: new ObjectId(orderId) }
      : { _id: orderId };
    const order = await db.collection("orders").findOne(orderFilter);

    if (!order) {
      return res.status(404).json({ error: "Order not found." });
    }

    if (order.buyerId !== reviewerId) {
      return res.status(403).json({ error: "You can only review your own orders." });
    }

    if (order.status !== "delivered") {
      return res.status(400).json({ error: "You can only review delivered orders." });
    }

    const existingReview = await db
      .collection("reviews")
      .findOne({ orderId: String(orderId) });

    if (existingReview) {
      return res.status(409).json({ error: "You have already reviewed this order." });
    }

    const newReview = {
      orderId: String(orderId),
      listingId: order.listingId,
      listingTitle: order.listingTitle || "Product",
      sellerId: order.sellerId,
      sellerName: order.sellerName || "Seller",
      reviewerId,
      reviewerName: req.user.name || order.buyerName || "Buyer",
      rating: numericRating,
      comment: (comment || "").trim(),
      createdAt: new Date(),
    };

    const result = await db.collection("reviews").insertOne(newReview);
    res.status(201).json({ _id: result.insertedId, ...newReview });
  } catch (err) {
    console.error("POST /api/reviews error:", err);
    res.status(500).json({ error: "Failed to submit review." });
  }
});

app.get("/api/reviews/user/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const reviews = await db
      .collection("reviews")
      .find({ reviewerId: userId })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(reviews);
  } catch (err) {
    console.error("GET /api/reviews/user error:", err);
    res.status(500).json({ error: "Failed to load user reviews." });
  }
});

app.get("/api/reviews/listing/:listingId", async (req, res) => {
  try {
    const { listingId } = req.params;
    const reviews = await db
      .collection("reviews")
      .find({ listingId })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(reviews);
  } catch (err) {
    console.error("GET /api/reviews/listing error:", err);
    res.status(500).json({ error: "Failed to load listing reviews." });
  }
});

app.get("/api/admin/reviews", verifyAuth, verifyAdmin, async (_req, res) => {
  try {
    const reviews = await db
      .collection("reviews")
      .find({})
      .sort({ createdAt: -1 })
      .toArray();
    res.json(reviews);
  } catch (err) {
    console.error("GET /api/admin/reviews error:", err);
    res.status(500).json({ error: "Failed to load reviews." });
  }
});

app.delete("/api/admin/reviews/:id", verifyAuth, verifyAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };

    const result = await db.collection("reviews").deleteOne(filter);
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: "Review not found." });
    }

    res.json({ success: true, message: "Review deleted." });
  } catch (err) {
    console.error("DELETE /api/admin/reviews/:id error:", err);
    res.status(500).json({ error: "Failed to delete review." });
  }
});

// ================= SSLCOMMERZ + PAYMENTS COLLECTION =================
app.post("/api/payments/sslcommerz/init", verifyAuth, async (req, res) => {
  try {
    const { listingId, buyerPhone, shippingAddress } = req.body;
    const buyerId = req.user.id;

    if (!listingId || !shippingAddress) {
      return res.status(400).json({ error: "Missing required order fields." });
    }

    const listingFilter = ObjectId.isValid(listingId)
      ? { _id: new ObjectId(listingId) }
      : { _id: listingId };
    const listing = await db.collection("listings").findOne(listingFilter);

    if (!listing) {
      return res.status(404).json({ error: "Listing not found." });
    }
    if (String(listing.sellerId) === req.user.id) {
      return res.status(403).json({ error: "You cannot buy your own listing." });
    }
    if (listing.status === "sold") {
      return res.status(400).json({ error: "This item has already been sold." });
    }

    const verifiedAmount = Number(listing.price);
    if (!verifiedAmount || verifiedAmount <= 0) {
      return res.status(400).json({ error: "Invalid listing price." });
    }

    const tranId = `TXN_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
    const clientUrl = process.env.CLIENT_URL || "http://localhost:3000";
    const serverUrl =
      process.env.SERVER_URL ||
      process.env.BASE_URL ||
      process.env.BETTER_AUTH_URL ||
      `http://localhost:${PORT}`;

    const newOrder = {
      listingId: String(listing._id),
      listingTitle: listing.title || "LoopMart Product",
      listingImage: listing.images?.[0] || "",
      price: verifiedAmount,
      sellerId: String(listing.sellerId || ""),
      sellerName: listing.sellerName || "Seller",
      buyerId: String(buyerId),
      buyerName: req.user.name || "Buyer",
      buyerEmail: req.user.email || "customer@example.com",
      buyerPhone: buyerPhone || "01700000000",
      shippingAddress: shippingAddress.trim(),
      paymentMethod: "SSLCommerz",
      paymentStatus: "pending",
      transactionId: tranId,
      status: "pending",
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const orderResult = await db.collection("orders").insertOne(newOrder);

    await db.collection("payments").insertOne({
      orderId: String(orderResult.insertedId),
      transactionId: tranId,
      buyerId: String(buyerId),
      buyerName: req.user.name || "Buyer",
      sellerId: String(listing.sellerId || ""),
      sellerName: listing.sellerName || "Seller",
      listingTitle: listing.title || "Product",
      amount: verifiedAmount,
      method: "SSLCommerz",
      status: "pending",
      gatewayResponse: null,
      createdAt: new Date(),
    });

    const data = {
      total_amount: verifiedAmount,
      currency: "BDT",
      tran_id: tranId,
      success_url: `${serverUrl}/api/payments/sslcommerz/success/${tranId}`,
      fail_url: `${serverUrl}/api/payments/sslcommerz/fail/${tranId}`,
      cancel_url: `${serverUrl}/api/payments/sslcommerz/cancel/${tranId}`,
      ipn_url: `${serverUrl}/api/payments/sslcommerz/ipn`,
      shipping_method: "Courier",
      product_name: listing.title || "Pre-owned Product",
      product_category: listing.category || "Marketplace",
      product_profile: "general",
      cus_name: req.user.name || "Buyer",
      cus_email: req.user.email || "customer@example.com",
      cus_add1: shippingAddress,
      cus_city: "Dhaka",
      cus_country: "Bangladesh",
      cus_phone: buyerPhone || "01700000000",
      ship_name: req.user.name || "Buyer",
      ship_add1: shippingAddress,
      ship_city: "Dhaka",
      ship_postcode: 1200,
      ship_country: "Bangladesh",
    };

    const sslcz = new SSLCommerzPayment(store_id, store_passwd, is_live);
    const apiResponse = await sslcz.init(data);

    if (apiResponse?.GatewayPageURL) {
      return res.json({ url: apiResponse.GatewayPageURL, tranId });
    }
    return res.status(400).json({ error: "Failed to create payment session." });
  } catch (err) {
    console.error("SSLCommerz init error:", err);
    res.status(500).json({ error: "Payment initialization failed." });
  }
});

app.post("/api/payments/sslcommerz/success/:tranId", async (req, res) => {
  const { tranId } = req.params;
  const clientUrl = process.env.CLIENT_URL || "http://localhost:3000";

  try {
    const order = await db.collection("orders").findOne({ transactionId: tranId });
    if (order && order.paymentStatus !== "paid") {
      await db.collection("orders").updateOne(
        { transactionId: tranId },
        { $set: { paymentStatus: "paid", status: "confirmed", paidAt: new Date(), updatedAt: new Date() } }
      );

      await db.collection("payments").updateOne(
        { transactionId: tranId },
        { $set: { status: "paid", gatewayResponse: req.body || null, paidAt: new Date() } }
      );

      if (ObjectId.isValid(order.listingId)) {
        await db.collection("listings").updateOne(
          { _id: new ObjectId(order.listingId) },
          { $set: { status: "sold", updatedAt: new Date() } }
        );
      }
    }
    res.redirect(`${clientUrl}/payment/success?tranId=${tranId}`);
  } catch (err) {
    console.error("SSLCommerz success error:", err);
    res.redirect(`${clientUrl}/payment/fail?tranId=${tranId}`);
  }
});

app.post("/api/payments/sslcommerz/fail/:tranId", async (req, res) => {
  const { tranId } = req.params;
  const clientUrl = process.env.CLIENT_URL || "http://localhost:3000";
  await db.collection("orders").updateOne(
    { transactionId: tranId },
    { $set: { paymentStatus: "failed", status: "cancelled", updatedAt: new Date() } }
  );
  await db.collection("payments").updateOne(
    { transactionId: tranId },
    { $set: { status: "failed", gatewayResponse: req.body || null } }
  );
  res.redirect(`${clientUrl}/payment/fail?tranId=${tranId}`);
});

app.post("/api/payments/sslcommerz/cancel/:tranId", async (req, res) => {
  const { tranId } = req.params;
  const clientUrl = process.env.CLIENT_URL || "http://localhost:3000";
  await db.collection("orders").updateOne(
    { transactionId: tranId },
    { $set: { paymentStatus: "failed", status: "cancelled", updatedAt: new Date() } }
  );
  await db.collection("payments").updateOne(
    { transactionId: tranId },
    { $set: { status: "failed", gatewayResponse: req.body || null } }
  );
  res.redirect(`${clientUrl}/payment/fail?tranId=${tranId}&cancelled=true`);
});

// Kono specific seller-er shob authentic reviews + average rating
app.get("/api/reviews/seller/:sellerId", async (req, res) => {
  try {
    const sellerId = req.params.sellerId;
    const reviews = await db
      .collection("reviews")
      .find({ sellerId })
      .sort({ createdAt: -1 })
      .toArray();

    const avgRating =
      reviews.length > 0
        ? Number(
            (
              reviews.reduce((sum, r) => sum + Number(r.rating || 0), 0) /
              reviews.length
            ).toFixed(1)
          )
        : 0;

    res.json({ reviews, avgRating, totalReviews: reviews.length });
  } catch (err) {
    console.error("GET /api/reviews/seller error:", err);
    res.status(500).json({ error: "Failed to load seller reviews" });
  }
});

// ================= START SERVER =================
if (process.env.VERCEL !== "1") {
  connectDB().then(() => {
    app.listen(PORT, () => {
      console.log(`🚀 Server running at http://localhost:${PORT}`);
    });
  });
}

export default app;