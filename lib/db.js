import { MongoClient } from "mongodb";
import dotenv from "dotenv"; // <-- ei line-ta add koro

dotenv.config();

const uri = process.env.MONGODB_URI;
if (!uri) {
  throw new Error("Missing MONGODB_URI in environment variables");
}

export const client = new MongoClient(uri);
export const db = client.db(process.env.DB_NAME || "LoopMartdb");

export async function connectDB() {
  await client.connect();
  console.log("✅ Connected to MongoDB:", db.databaseName);
}