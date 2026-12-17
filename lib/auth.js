import {betterAuth} from "better-auth";
import {mongodbAdapter} from "better-auth/adapters/mongodb";
import {db,client} from "./db.js";

export const auth=betterAuth({
    database:mongodbAdapter(db,{client}),
    secret:process.env.BETTER_AUTH_SECRET,
    baseURL:process.env.BASE_URL || "http://localhost:5000",
    trustedOrigins:process.env.TRUSTED_ORIGINS?.split(",") || ["http://localhost:3000"],
    emailAndPassword:{
        enabled:true,
        minPasswordLength:6,

    },
    user:{
        additionalFields:{
            role:{
                type:String,
                required:false,
                defaultValue:"user",
                input:true,
            },
location:{
    type:String,
    required:false,
    defaultValue:"Dhaka",
    input:true,
},
sellerStatus: {
        type: "string",
        required: false,
        defaultValue: "none",
        input: false,
      },
    },
  },
})