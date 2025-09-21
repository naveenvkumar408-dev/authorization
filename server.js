import express from 'express'
import bodyParser from 'body-parser'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'

const app = express();
app.use(bodyParser.json());

let users = [];

const MY_SECRET = "mypassword1234";

app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  // Check if username already exists
  const existingUser = users.find((user) => user.username === username);
  if (existingUser) {
    return res.status(400).json({ message: "User already exists" });
  }

  // Hash password
  const hashedPassword = await bcrypt.hash(password, 10);

  // Store user details in the given empty array
  users.push({ username, password: hashedPassword });

  res.json({ message: "User registered successfully" });
});

app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  // i will find the user
  const user = users.find((u) => u.username === username);
  if (!user) {
    return res.status(400).json({ message: "Invalid credentials" });
  }

  // i am Comparing the password
  const isPasswordValid = await bcrypt.compare(password, user.password);
  if (!isPasswordValid) {
    return res.status(400).json({ message: "Invalid credentials" });
  }

  const token = jwt.sign({ username: user.username }, MY_SECRET, {
    expiresIn: "1h",
  });

  res.json({ message: "Login successful", token });
});

app.get("/profile", (req, res) => {
  const authHeader = req.headers["authorization"];

  if (!authHeader) {
    return res.status(401).json({ message: "Unauthorized: No token provided" });
  }

  const token = authHeader.split(" ")[1]; // Extract token after 'Bearer'

  try {
    const decoded = jwt.verify(token, MY_SECRET);
    res.json({ message: `Welcome ${decoded.username}` });
  } catch (err) {
    res.status(401).json({ message: "Unauthorized: Invalid or expired token" });
  }
});

// Starting the Server
app.listen(3000, () => {
  console.log("Server running on http://localhost:3000");
});