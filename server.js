import "dotenv/config";
import express from "express";
import cors from "cors";
import crypto from "crypto";
import jwt from "jsonwebtoken";
import axios from "axios";
import jwkToPem from "jwk-to-pem";

const app = express();
app.use(cors());
app.use(express.json());

// Configuration
const config = {
  clientId: process.env.CLIENT_ID,
  tokenEndpoint: process.env.TOKEN_ENDPOINT,
  authorizationEndpoint: process.env.AUTHORIZATION_ENDPOINT,
  userInfoEndpoint: process.env.USERINFO_ENDPOINT,
  redirectUri: process.env.REDIRECT_URI || "http://localhost:58457/callback",
  privateKeyBase64: process.env.PRIVATE_KEY,
};
console.log("🚀 ~ config:", config.redirectUri);

// Store code verifiers by state
const codeVerifiers = new Map();

// 1. Generate PKCE codes and redirect URL
app.get("/api/auth/initiate", (req, res) => {
  const state = crypto.randomBytes(16).toString("hex");
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier)
    .digest("base64url");

  codeVerifiers.set(state, codeVerifier);

  // Build authorization URL
  const authUrl = new URL(config.authorizationEndpoint);
  authUrl.searchParams.set("client_id", config.clientId);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("redirect_uri", config.redirectUri);
  authUrl.searchParams.set("scope", "openid profile email");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  // Optional: Add claims for KYC data
  const claims = {
    userinfo: {
      name: { essential: true },
      phone_number: { essential: true },
      email: { essential: true },
      gender: { essential: true },
      birthdate: { essential: true },
      address: { essential: true },
      nationality: { essential: true },
      picture: { essential: true },
    },
  };
  authUrl.searchParams.set("claims", JSON.stringify(claims));

  res.json({
    authUrl: authUrl.toString(),
    state,
  });
});

// 2. FIXED: Generate Client Assertion JWT with proper PEM conversion
const generateClientAssertion = () => {
  try {
    if (!config.privateKeyBase64) {
      throw new Error("Private key not configured");
    }
    // Decode the base64 JWK
    const jwkJson = Buffer.from(config.privateKeyBase64, "base64").toString(
      "utf8"
    );
    const jwk = JSON.parse(jwkJson);

    console.log("JWK key type:", jwk.kty);
    console.log("JWK has private key:", !!jwk.d);

    // Convert JWK to PEM format for signing
    const privateKeyPem = jwkToPem(jwk, { private: true });

    // Create the JWT payload
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      iss: config.clientId,
      sub: config.clientId,
      aud: config.tokenEndpoint,
      iat: now,
      exp: now + 5 * 60, // 5 minutes (shorter for security)
    };

    console.log("JWT Payload:", payload);

    // Sign the JWT with the PEM private key
    const signedJWT = jwt.sign(payload, privateKeyPem, {
      algorithm: "RS256",
      header: {
        typ: "JWT",
      },
    });

    console.log("Client assertion generated successfully");
    return signedJWT;
  } catch (error) {
    console.error("Error generating client assertion:", error);
    throw new Error(`Failed to generate client assertion: ${error.message}`);
  }
};

// 3. Handle callback and exchange code for tokens
app.post("/api/auth/token", async (req, res) => {
  try {
    const { code, state } = req.body;

    // Retrieve stored code verifier
    const codeVerifier = codeVerifiers.get(state);
    if (!codeVerifier) {
      return res.status(400).json({ error: "Invalid state" });
    }

    // Generate client assertion
    const clientAssertion = generateClientAssertion();

    // Prepare token request
    const tokenData = new URLSearchParams();
    tokenData.append("grant_type", "authorization_code");
    tokenData.append("client_id", config.clientId);
    tokenData.append("code", code);
    tokenData.append("redirect_uri", config.redirectUri);
    tokenData.append("code_verifier", codeVerifier);
    tokenData.append(
      "client_assertion_type",
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
    tokenData.append("client_assertion", clientAssertion);

    console.log("Making token request to:", config.tokenEndpoint);

    // Exchange code for tokens
    const tokenResponse = await axios.post(config.tokenEndpoint, tokenData, {
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      timeout: 10000,
    });

    // Clean up used code verifier
    codeVerifiers.delete(state);

    console.log("Token exchange successful");
    res.json(tokenResponse.data);
  } catch (error) {
    console.error(
      "Token exchange error:",
      error.response?.data || error.message
    );

    // Handle specific errors
    if (error.response?.data?.error === "invalid_assertion") {
      return res.status(400).json({
        error: "Invalid client assertion",
        details: "Check your private key format and JWT signing",
      });
    }

    res.status(500).json({
      error: "Token exchange failed",
      details: error.response?.data || error.message,
    });
  }
});

// 4. Get user info
app.post("/api/auth/userinfo", async (req, res) => {
  try {
    const { accessToken } = req.body;

    const userInfoResponse = await axios.get(config.userInfoEndpoint, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    });

    let userInfo = userInfoResponse.data;

    // If userInfo is a JWT string, decode it
    if (typeof userInfo === "string") {
      try {
        const decoded = jwt.decode(userInfo, { complete: true });
        if (decoded) {
          userInfo = decoded.payload;
        }
      } catch (decodeError) {
        console.warn("Failed to decode JWT userinfo:", decodeError);
      }
    }

    res.json(userInfo);
  } catch (error) {
    console.error("UserInfo error:", error.response?.data || error.message);
    res.status(500).json({
      error: "Failed to fetch user info",
      details: error.response?.data || error.message,
    });
  }
});

// 5. Test endpoint to verify client assertion generation
app.get("/api/test-client-assertion", (req, res) => {
  try {
    const clientAssertion = generateClientAssertion();
    const decoded = jwt.decode(clientAssertion);

    res.json({
      success: true,
      clientAssertion: clientAssertion,
      decodedHeader: jwt.decode(clientAssertion, { complete: true }).header,
      decodedPayload: decoded,
      message: "Client assertion generated successfully",
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: error.message,
    });
  }
});

app.listen(5001, () => {
  console.log("Server running on port 5001");
  console.log(
    "Test client assertion: http://localhost:5000/api/test-client-assertion"
  );
});
