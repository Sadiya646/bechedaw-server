import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { toNodeHandler } from "better-auth/node";
import { connectDB } from "./lib/db.js";
import { auth } from "./lib/auth.js";

dotenv.config();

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

// BetterAuth handler (MUST be before express.json())
app.all("/api/auth/*splat", toNodeHandler(auth));

app.use(express.json());

app.get("/", (_req, res) => {
  res.json({ status: "ok", message: "Bechedaw API running" });
});

//get all categories
app.get("/api/categories",async(req,res)=>{
  try{
    const categories=await db.collection("categories").find().toArray();
    res.json(categories);

  }catch(err){
    res.status(500).json({error:"Failed to fetch categories"});
  }
})
//get all Listings(with search, category sort pagination)
 app.get("/api/listings", async(req,res)=>{
try{
  const{
    search="",
    category="",
    page=1,
    limit=10,
    condition="",
    sort="newest"
  }=req.query;

const query={status:{$ne:"deleted"}};
if(search.trim()){
  query.$or=[
    {title:{$regex:search.trim(),$options:"i"}},
    {description:{$regex:search.trim(),$options:"i"}},
    {location:{$regex:search.trim(),$options:"i"}}
  ]
}

if(category && category !=="all"){
  query.category=category;
}
if (condition && condition !== "all") {
      query.condition = condition;
    }

    let sortOption={
      createdAt:-1
    }
    if(sort==="price_asc")sortOption={price:1};
    if(sort==="price_desc")sortOption={price:-1};

    const pageNum=Math.max(1,parseInt(page,10)||1);
    const limitNum=Math.max(1,parseInt(limit,10)||12);
    const skip=(pageNum-1)*limitNum;

    const [items,totalCount] = await Promise.all([
      db.collection("listings").find(query).sort(sortOption).skip(skip).limit(limitNum).toArray(),
      db.collection("listings").countDocuments(query)
    ]);
    res.json({
      items,
      total: totalCount,
      page:pageNum,
      totalPages:Math.ceil(totalCount/limitNum)
    })

  } catch (err) {
    console.error("Error fetching listings:", err);
    res.status(500).json({ error: "Failed to fetch listings" });
  }
})










async function start() {
  await connectDB();
  app.listen(PORT, () => {
    console.log(`🚀 Server running at http://localhost:${PORT}`);
  });
}

start();