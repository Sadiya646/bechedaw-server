import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { ObjectId } from "mongodb";
import { toNodeHandler } from "better-auth/node";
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
    origin: process.env.CLIENT_URL || "http://localhost:3000",
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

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

// Helper: Check if a user is blocked by admin
async function isUserBlocked(userId) {
  if (!userId) return false;
  const userFilter = ObjectId.isValid(userId)
    ? { _id: new ObjectId(userId) }
    : { id: userId };

  const user = await db.collection("user").findOne(userFilter);
  return Boolean(user?.isBlocked);
}

app.get("/", (_req, res) => {
  res.json({ status: "ok", message: "Bechedaw API running" });
});

// Challenge 1: Bechedaw AI Shopping Assistant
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

    // Fetch real platform data safely (no sensitive user info)
    const [listings, categories] = await Promise.all([
      db
        .collection("listings")
        .find({ status: { $ne: "deleted" } })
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
You are "Maya", a helpful, friendly AI shopping assistant for Bechedaw.com (a community buy & sell marketplace for pre-owned goods in Bangladesh).

RULES:
- Recommend ONLY listings from the REAL PLATFORM DATA below. Never invent listings, prices, or availability.
- Prices are in BDT (৳).
- When a user asks for a product or its link (e.g., highest price, lowest price, cheapest, or a specific item), ALWAYS include the clickable link in this exact Markdown format: [Product Title](/listings/LISTING_ID) using the listing's exact _id field.
- Answer FAQs about buying, selling, Stripe payments, seller approval, and reviews clearly and concisely.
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

// 1. Get all categories
app.get("/api/categories", async (req, res) => {
  try {
    const categories = await db.collection("categories").find().toArray();
    res.json(categories);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch categories" });
  }
});

// 2. Get all Listings (Backend-driven search, filter, sort & pagination)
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
    } = req.query;

    const query = { status: { $ne: "deleted" } };

    // Search by title, description, or location
    if (search.trim()) {
      query.$or = [
        { title: { $regex: search.trim(), $options: "i" } },
        { description: { $regex: search.trim(), $options: "i" } },
        { location: { $regex: search.trim(), $options: "i" } },
      ];
    }

    // Filter by category (case-insensitive)
    if (category && category !== "all") {
      query.category = { $regex: new RegExp(`^${category.trim()}$`, "i") };
    }

    // Filter by condition (case-insensitive)
    if (condition && condition !== "all") {
      query.condition = { $regex: new RegExp(`^${condition.trim()}$`, "i") };
    }

    // Filter by location (partial match, case-insensitive)
    if (location && location !== "all") {
      query.location = { $regex: location.trim(), $options: "i" };
    }

    // Filter by price range (min / max)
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

    // Sort options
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

// 3. Get single listing by id
app.get("/api/listings/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const listing = await db.collection("listings").findOne(filter);
    if (!listing) {
      return res.status(404).json({ error: "Listing not found" });
    }
    res.json(listing);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch listing" });
  }
});

// 4. Create new listing (seller/admin only)
app.post("/api/listings", async (req, res) => {
  try {
    const body = req.body;
    const userRole = body.sellerRole || body.userRole || "user";

    if (await isUserBlocked(body.sellerId)) {
      return res.status(403).json({
        error: "Your account has been blocked by admin.",
      });
    }

    if (userRole !== "seller" && userRole !== "admin") {
      return res.status(403).json({
        error: "Only approved sellers can post listings.",
      });
    }

    const newListing = {
      title: body.title,
      description: body.description,
      price: Number(body.price),
      category: body.category,
      condition: body.condition || "Used",
      location: body.location,
      images: body.images || [],
      sellerId: body.sellerId,
      sellerName: body.sellerName,
      status: "active",
      createdAt: new Date(),
    };

    const result = await db.collection("listings").insertOne(newListing);
    res.status(201).json({ _id: result.insertedId, ...newListing });
  } catch (err) {
    console.error("POST /api/listings error:", err);
    res.status(500).json({ error: err.message || "Failed to create listing" });
  }
});

// 5. Get listings by seller id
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

// 6. Update listing status/details (owner seller or admin only)
app.patch("/api/listings/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };

    const userRole = req.body.userRole || req.body.sellerRole;
    if (userRole && userRole !== "seller" && userRole !== "admin") {
      return res.status(403).json({
        error: "Only approved sellers can edit listings.",
      });
    }

    const existingListing = await db.collection("listings").findOne(filter);
    if (!existingListing) {
      return res.status(404).json({ error: "Listing not found" });
    }

    if (
      userRole !== "admin" &&
      req.body.sellerId &&
      existingListing.sellerId !== req.body.sellerId
    ) {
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

    const result = await db
      .collection("listings")
      .updateOne(filter, { $set: updateFields });

    if (result.matchedCount === 0) {
      return res.status(404).json({ error: "Listing not found" });
    }

    res.json({ success: true, ...updateFields });
  } catch (err) {
    console.error("PATCH /api/listings error:", err);
    res.status(500).json({ error: "Failed to update listing" });
  }
});

// 7. Delete Listing (Permanent delete)
app.delete("/api/listings/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };

    const result = await db.collection("listings").deleteOne(filter);
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: "Listing not found" });
    }

    res.json({ success: true, message: "Listing deleted" });
  } catch (err) {
    console.error("DELETE /api/listings error:", err);
    res.status(500).json({ error: "Failed to delete listing" });
  }
});

// 8. Create new order (buyer only - sellers cannot buy anything)
app.post("/api/orders", async (req, res) => {
  try {
    const body = req.body;
    if (!body.listingId || !body.buyerId || !body.shippingAddress) {
      return res.status(400).json({ error: "Missing required fields" });
    }

    if (await isUserBlocked(body.buyerId)) {
      return res.status(403).json({
        error: "Your account has been blocked by admin.",
      });
    }

    // Seller accounts cannot buy any item
    if (body.buyerRole === "seller") {
      return res.status(403).json({
        error: "Seller accounts are not allowed to purchase products.",
      });
    }

    // Extra safety: nobody can buy their own listing
    if (ObjectId.isValid(body.listingId)) {
      const listing = await db
        .collection("listings")
        .findOne({ _id: new ObjectId(body.listingId) });

      if (listing && listing.sellerId === body.buyerId) {
        return res.status(403).json({
          error: "You cannot buy your own listing.",
        });
      }
    }

    const newOrder = {
      listingId: body.listingId,
      listingTitle: body.listingTitle,
      listingImage: body.listingImage || "",
      price: Number(body.price),
      sellerId: body.sellerId,
      sellerName: body.sellerName || "Seller",
      buyerId: body.buyerId,
      buyerName: body.buyerName || "Buyer",
      buyerPhone: body.buyerPhone,
      shippingAddress: body.shippingAddress,
      paymentMethod: body.paymentMethod || "Cash on Delivery",
      status: "pending", // pending | confirmed | delivered | cancelled
      createdAt: new Date(),
    };

    const result = await db.collection("orders").insertOne(newOrder);
    res.status(201).json({ _id: result.insertedId, ...newOrder });
  } catch (err) {
    console.error("POST /api/orders error:", err);
    res.status(500).json({ error: "Failed to place order" });
  }
});

// 9. Get Orders by Buyer ID
app.get("/api/orders/buyer/:buyerId", async (req, res) => {
  try {
    const { buyerId } = req.params;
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

// 9b. Get Orders by Seller ID (Received Orders)
app.get("/api/orders/seller/:sellerId", async (req, res) => {
  try {
    const { sellerId } = req.params;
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

// 9c. Update Order Status (Seller only: pending | confirmed | delivered | cancelled)
app.patch("/api/orders/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const { status, sellerId } = req.body;
    const allowedStatuses = ["pending", "confirmed", "delivered", "cancelled"];

    if (!allowedStatuses.includes(status)) {
      return res.status(400).json({ error: "Invalid order status." });
    }

    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const existingOrder = await db.collection("orders").findOne(filter);

    if (!existingOrder) {
      return res.status(404).json({ error: "Order not found." });
    }

    if (sellerId && existingOrder.sellerId !== sellerId) {
      return res.status(403).json({
        error: "You can only update orders for your own listings.",
      });
    }

    await db.collection("orders").updateOne(filter, { $set: { status } });
    res.json({ success: true, status });
  } catch (err) {
    console.error("PATCH /api/orders error:", err);
    res.status(500).json({ error: "Failed to update order status" });
  }
});

// 9d. Cancel Order (Buyer only - only allowed if status is pending)
app.patch("/api/orders/:id/cancel", async (req, res) => {
  try {
    const { id } = req.params;
    const { buyerId } = req.body;

    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };
    const order = await db.collection("orders").findOne(filter);

    if (!order) {
      return res.status(404).json({ error: "Order not found." });
    }

    if (order.buyerId !== buyerId) {
      return res.status(403).json({ error: "You can only cancel your own orders." });
    }

    if (order.status !== "pending") {
      return res.status(400).json({
        error: "Only pending orders can be cancelled.",
      });
    }

    await db
      .collection("orders")
      .updateOne(filter, { $set: { status: "cancelled" } });

    res.json({ success: true, status: "cancelled" });
  } catch (err) {
    console.error("PATCH /api/orders/:id/cancel error:", err);
    res.status(500).json({ error: "Failed to cancel order." });
  }
});

// 10. Toggle Wishlist (Add if not saved, Remove if already saved)
app.post("/api/wishlist/toggle", async (req, res) => {
  try {
    const { userId, listingId, title, price, image, location, condition } =
      req.body;
    if (!userId || !listingId) {
      return res
        .status(400)
        .json({ error: "userId and listingId are required" });
    }

    const existing = await db
      .collection("wishlists")
      .findOne({ userId, listingId });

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
    res
      .status(201)
      .json({ saved: true, message: "Saved to wishlist", item: newItem });
  } catch (err) {
    console.error("POST /api/wishlist/toggle error:", err);
    res.status(500).json({ error: "Failed to update wishlist" });
  }
});

// 11. Get User Wishlist by userId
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

// 12. Check if a specific listing is in user's wishlist
app.get("/api/wishlist/:userId/:listingId", async (req, res) => {
  try {
    const { userId, listingId } = req.params;
    const existing = await db
      .collection("wishlists")
      .findOne({ userId, listingId });
    res.json({ saved: !!existing });
  } catch (err) {
    console.error("GET /api/wishlist/check error:", err);
    res.status(500).json({ error: "Failed to check wishlist" });
  }
});

// 13. Apply to become a seller
app.post("/api/seller/apply", async (req, res) => {
  try {
    const { userId, userName, userEmail, shopName, phone, address, nid, bio } =
      req.body;

    if (!userId || !shopName || !phone || !address) {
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
      userName: userName || "User",
      userEmail: userEmail || "",
      shopName: shopName.trim(),
      phone: phone.trim(),
      address: address.trim(),
      nid: nid?.trim() || "",
      bio: bio?.trim() || "",
      status: "pending", // pending | approved | rejected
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

// 14. Get seller application status by userId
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

// 15. Get Seller Profile by userId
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
    });
  } catch (err) {
    console.error("GET /api/seller/profile error:", err);
    res.status(500).json({ error: "Failed to load seller profile." });
  }
});

// 16. Update Seller Profile
app.patch("/api/seller/profile/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
    const { name, shopName, phone, address, bio, userRole } = req.body;

    if (userRole && userRole !== "seller" && userRole !== "admin") {
      return res.status(403).json({
        error: "Only sellers can update seller profile settings.",
      });
    }

    const updateData = { updatedAt: new Date() };
    if (name !== undefined) updateData.name = name.trim();
    if (shopName !== undefined) updateData.shopName = shopName.trim();
    if (phone !== undefined) updateData.phone = phone.trim();
    if (address !== undefined) updateData.address = address.trim();
    if (bio !== undefined) updateData.bio = bio.trim();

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

// 17. Get User (Buyer) Profile by userId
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

// 18. Update User (Buyer/Admin) Profile
app.patch("/api/user/profile/:userId", async (req, res) => {
  try {
    const { userId } = req.params;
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

// 19. Admin: Get Dashboard Stats
app.get("/api/admin/stats", async (req, res) => {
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

// Challenge 4: Admin Analytics with MongoDB Aggregation Pipelines
app.get("/api/admin/analytics", async (req, res) => {
  try {
    const [
      userRolesAgg,
      listingStatusAgg,
      popularCategoriesAgg,
      revenueAndOrdersAgg,
      monthlyTrendsAgg,
      sellerAppsAgg,
    ] = await Promise.all([
      // 1. User counts grouped by role
      db
        .collection("user")
        .aggregate([
          {
            $group: {
              _id: { $ifNull: ["$role", "user"] },
              count: { $sum: 1 },
            },
          },
          { $sort: { count: -1 } },
        ])
        .toArray(),

      // 2. Listing status distribution (active, pending, sold, rejected)
      db
        .collection("listings")
        .aggregate([
          { $match: { status: { $ne: "deleted" } } },
          {
            $group: {
              _id: { $ifNull: ["$status", "active"] },
              count: { $sum: 1 },
            },
          },
          { $sort: { count: -1 } },
        ])
        .toArray(),

      // 3. Most popular categories by listing count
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
          {
            $project: {
              _id: 0,
              category: "$_id",
              count: 1,
            },
          },
        ])
        .toArray(),

      // 4. Total Orders & Revenue (excluding cancelled orders)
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
                $sum: {
                  $cond: [{ $eq: ["$status", "delivered"] }, 1, 0],
                },
              },
            },
          },
        ])
        .toArray(),

      // 5. Monthly order & revenue trends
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

      // 6. Seller applications breakdown
      db
        .collection("sellerApplications")
        .aggregate([
          {
            $group: {
              _id: { $ifNull: ["$status", "pending"] },
              count: { $sum: 1 },
            },
          },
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

// 20. Admin: Get all Seller Applications
app.get("/api/admin/seller-applications", async (req, res) => {
  try {
    const apps = await db
      .collection("sellerApplications")
      .find({})
      .sort({ createdAt: -1 })
      .toArray();
    res.json(apps);
  } catch (err) {
    console.error("GET /api/admin/seller-applications error:", err);
    res.status(500).json({ error: "Failed to load seller applications." });
  }
});

// 21. Admin: Approve or Reject Seller Application
app.patch("/api/admin/seller-applications/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const { status, userRole } = req.body;

    if (userRole && userRole !== "admin") {
      return res.status(403).json({ error: "Admin access required." });
    }

    if (!["approved", "rejected"].includes(status)) {
      return res.status(400).json({ error: "Invalid status." });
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

// 22. Admin: Get all Users
app.get("/api/admin/users", async (req, res) => {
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

// 23. Admin: Update User Role (user | seller)
app.patch("/api/admin/users/:userId/role", async (req, res) => {
  try {
    const { userId } = req.params;
    const { role, adminRole } = req.body;

    if (adminRole && adminRole !== "admin") {
      return res.status(403).json({ error: "Admin access required." });
    }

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

// 24. Admin: Block or Unblock a User/Seller
app.patch("/api/admin/users/:userId/block", async (req, res) => {
  try {
    const { userId } = req.params;
    const { isBlocked, adminRole } = req.body;

    if (adminRole && adminRole !== "admin") {
      return res.status(403).json({ error: "Admin access required." });
    }

    const userFilter = ObjectId.isValid(userId)
      ? { _id: new ObjectId(userId) }
      : { id: userId };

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

    res.json({
      success: true,
      isBlocked: Boolean(isBlocked),
      message: isBlocked
        ? "User has been blocked."
        : "User has been unblocked.",
    });
  } catch (err) {
    console.error("PATCH /api/admin/users/:userId/block error:", err);
    res.status(500).json({ error: "Failed to update block status." });
  }
});

// 25. Admin: Get all Orders
app.get("/api/admin/orders", async (_req, res) => {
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

// 26. Admin: Update or Cancel any Order
app.patch("/api/admin/orders/:id/status", async (req, res) => {
  try {
    const { id } = req.params;
    const { status, adminRole } = req.body;
    const allowedStatuses = ["pending", "confirmed", "delivered", "cancelled"];

    if (adminRole && adminRole !== "admin") {
      return res.status(403).json({ error: "Admin access required." });
    }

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

// 27. Admin: Create Category
app.post("/api/admin/categories", async (req, res) => {
  try {
    const { name, slug, icon, image, description, adminRole } = req.body;

    if (adminRole && adminRole !== "admin") {
      return res.status(403).json({ error: "Admin access required." });
    }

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

// 28. Admin: Update Category
app.patch("/api/admin/categories/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const { name, slug, icon, image, description, adminRole } = req.body;

    if (adminRole && adminRole !== "admin") {
      return res.status(403).json({ error: "Admin access required." });
    }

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

// 29. Admin: Delete Category
app.delete("/api/admin/categories/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const filter = ObjectId.isValid(id) ? { _id: new ObjectId(id) } : { _id: id };

    const result = await db.collection("categories").deleteOne(filter);
    if (result.deletedCount === 0) {
      return res.status(404).json({ error: "Category not found." });
    }

    res.json({ success: true, message: "Category deleted." });
  } catch (err) {
    console.error("DELETE /api/admin/categories/:id error:", err);
    res.status(500).json({ error: "Failed to delete category." });
  }
});

async function start() {
  await connectDB();
  app.listen(PORT, () => {
    console.log(`🚀 Server running at http://localhost:${PORT}`);
  });
}


// ================= REVIEWS SYSTEM =================

// 1. Submit a review (Buyer only, delivered order only, once per order)
app.post("/api/reviews", async (req, res) => {
  try {
    const { orderId, reviewerId, reviewerName, rating, comment } = req.body;

    if (!orderId || !reviewerId || !rating) {
      return res
        .status(400)
        .json({ error: "orderId, reviewerId, and rating are required." });
    }

    const numericRating = Number(rating);
    if (Number.isNaN(numericRating) || numericRating < 1 || numericRating > 5) {
      return res
        .status(400)
        .json({ error: "Rating must be between 1 and 5." });
    }

    if (await isUserBlocked(reviewerId)) {
      return res
        .status(403)
        .json({ error: "Your account has been blocked by admin." });
    }

    // Verify order exists, belongs to reviewer, and is delivered
    const orderFilter = ObjectId.isValid(orderId)
      ? { _id: new ObjectId(orderId) }
      : { _id: orderId };
    const order = await db.collection("orders").findOne(orderFilter);

    if (!order) {
      return res.status(404).json({ error: "Order not found." });
    }

    if (order.buyerId !== reviewerId) {
      return res
        .status(403)
        .json({ error: "You can only review your own orders." });
    }

    if (order.status !== "delivered") {
      return res
        .status(400)
        .json({ error: "You can only review delivered orders." });
    }

    // Prevent duplicate reviews for the same order
    const existingReview = await db
      .collection("reviews")
      .findOne({ orderId: String(orderId) });

    if (existingReview) {
      return res
        .status(409)
        .json({ error: "You have already reviewed this order." });
    }

    const newReview = {
      orderId: String(orderId),
      listingId: order.listingId,
      listingTitle: order.listingTitle || "Product",
      sellerId: order.sellerId,
      sellerName: order.sellerName || "Seller",
      reviewerId,
      reviewerName: reviewerName || order.buyerName || "Buyer",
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

// 2. Get reviews by reviewer (User Dashboard -> My Reviews)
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

// 3. Get reviews for a listing (Public Listing Details page)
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

// 4. Admin: Get all reviews
app.get("/api/admin/reviews", async (_req, res) => {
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

// 5. Admin: Delete a review
app.delete("/api/admin/reviews/:id", async (req, res) => {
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

// ================= CHALLENGE 3: AUTH & RBAC MIDDLEWARE =================
// Supports BetterAuth session cookie / Authorization Bearer token
// and verifies real role & sellerStatus directly from MongoDB `user` / `users` collection.

const getUserCollection = () => db.collection("user"); // BetterAuth default collection

const verifyAuth = async (req, res, next) => {
  try {
    // 1. Extract token from Authorization header or BetterAuth cookie
    const authHeader = req.headers.authorization || "";
    const bearerToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7).trim()
      : null;

    // 2. Fallback: look up BetterAuth session token in MongoDB `session` collection
    let sessionDoc = null;
    if (bearerToken) {
      sessionDoc = await db.collection("session").findOne({ token: bearerToken });
    }

    // Also accept raw cookie if frontend sends credentials: "include"
    if (!sessionDoc && req.headers.cookie) {
      const match = req.headers.cookie.match(/better-auth\.session_token=([^;]+)/);
      if (match?.[1]) {
        const rawToken = decodeURIComponent(match[1]).split(".")[0];
        sessionDoc = await db.collection("session").findOne({ token: rawToken });
      }
    }

    let userId = sessionDoc?.userId ? String(sessionDoc.userId) : null;

    // Transitional fallback header for testing if cookie isn't forwarded across localhost ports
    if (!userId && req.headers["x-user-id"]) {
      userId = String(req.headers["x-user-id"]);
    }

    if (!userId) {
      return res.status(401).json({ error: "Unauthorized: Please login first." });
    }

    // Fetch real user record from DB (never trust role from req.body)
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
};

const verifyAdmin = (req, res, next) => {
  if (!req.user || req.user.role !== "admin") {
    return res.status(403).json({ error: "Forbidden: Admin access only." });
  }
  next();
};

const verifyApprovedSeller = (req, res, next) => {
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
};





// ================= SSLCOMMERZ + PAYMENTS COLLECTION (SECURED) =================

// 1. Initiate Payment (DB Price Lookup + Duplicate Guard + Pending Payment Record)
app.post("/api/payments/sslcommerz/init", async (req, res) => {
  try {
    const {
      listingId,
      buyerId,
      buyerName,
      buyerEmail,
      buyerPhone,
      shippingAddress,
    } = req.body;

    if (!listingId || !buyerId || !shippingAddress) {
      return res.status(400).json({ error: "Missing required order fields." });
    }

    if (await isUserBlocked(buyerId)) {
      return res.status(403).json({ error: "Your account has been blocked by admin." });
    }

    // Fetch real listing from DB (NEVER trust frontend-supplied price!)
    const listingFilter = ObjectId.isValid(listingId)
      ? { _id: new ObjectId(listingId) }
      : { _id: listingId };
    const listing = await db.collection("listings").findOne(listingFilter);

    if (!listing) {
      return res.status(404).json({ error: "Listing not found." });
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
    const serverUrl = process.env.SERVER_URL || `http://localhost:${PORT}`;

    // Save pending order
    const newOrder = {
      listingId: String(listing._id),
      listingTitle: listing.title || "Bechedaw Product",
      listingImage: listing.images?.[0] || "",
      price: verifiedAmount,
      sellerId: String(listing.sellerId || ""),
      sellerName: listing.sellerName || "Seller",
      buyerId: String(buyerId),
      buyerName: buyerName || "Buyer",
      buyerEmail: buyerEmail || "customer@example.com",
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

    // Save pending transaction record in dedicated `payments` collection
    await db.collection("payments").insertOne({
      orderId: String(orderResult.insertedId),
      transactionId: tranId,
      buyerId: String(buyerId),
      buyerName: buyerName || "Buyer",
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
      cus_name: buyerName || "Buyer",
      cus_email: buyerEmail || "customer@example.com",
      cus_add1: shippingAddress,
      cus_city: "Dhaka",
      cus_country: "Bangladesh",
      cus_phone: buyerPhone || "01700000000",
      ship_name: buyerName || "Buyer",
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

// 2. Payment Success Callback (Updates `orders`, `payments`, and `listings`)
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

// 3. Payment Fail & Cancel Callbacks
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

// 4. Admin: Get All Payment Transactions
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

// ================= ADMIN LISTING APPROVAL & FEATURE =================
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

// ================= ORDER STATUS FLOW (SHIPPED / DELIVERED) =================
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

    // Only buyer can mark delivered; seller/admin can mark shipped
    if (status === "shipped" && req.user.role !== "admin" && order.sellerId !== req.user.id) {
      return res.status(403).json({ error: "Only the seller or admin can mark an order as shipped." });
    }
    if (status === "delivered" && req.user.role !== "admin" && order.buyerId !== req.user.id) {
      return res.status(403).json({ error: "Only the buyer or admin can mark an order as delivered." });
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





start();