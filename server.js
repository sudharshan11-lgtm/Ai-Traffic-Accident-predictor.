
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const dotenv = require("dotenv");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

dotenv.config();

const app = express();

app.use(cors());
app.use(express.json());

// Database connection
mongoose.connect(process.env.MONGODB_URI)
    .then(() => console.log("MongoDB Connected"))
    .catch(err => console.log("Database Error:", err.message));

// User Schema
const userSchema = new mongoose.Schema({
    name: {
        type: String,
        required: true
    },
    email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true
    },
    password: {
        type: String,
        required: true
    },
    role: {
        type: String,
        default: "user"
    }
}, { timestamps: true });

const User = mongoose.model("User", userSchema);

// Authentication middleware
function authenticateToken(req, res, next) {
    const authHeader = req.headers.authorization;
    const token = authHeader && authHeader.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            message: "Access denied"
        });
    }

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({
                message: "Invalid token"
            });
        }

        req.user = user;
        next();
    });
}

// Admin middleware
function adminOnly(req, res, next) {
    if (req.user.role !== "admin") {
        return res.status(403).json({
            message: "Admin access required"
        });
    }

    next();
}

// Home API
app.get("/", (req, res) => {
    res.json({
        message: "AI Traffic Accident Prediction API is running"
    });
});

// Register API
app.post("/api/register", async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({
                message: "All fields are required"
            });
        }

        if (password.length < 6) {
            return res.status(400).json({
                message: "Password must contain at least 6 characters"
            });
        }

        const existingUser = await User.findOne({ email });

        if (existingUser) {
            return res.status(409).json({
                message: "Email already registered"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const user = await User.create({
            name,
            email,
            password: hashedPassword
        });

        res.status(201).json({
            message: "Registration successful",
            userId: user._id
        });

    } catch (error) {
        res.status(500).json({
            message: "Registration failed"
        });
    }
});

// Login API
app.post("/api/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email });

        if (!user) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        const validPassword = await bcrypt.compare(
            password,
            user.password
        );

        if (!validPassword) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        const token = jwt.sign(
            {
                id: user._id,
                role: user.role
            },
            process.env.JWT_SECRET,
            { expiresIn: "1d" }
        );

        res.json({
            message: "Login successful",
            token,
            user: {
                name: user.name,
                email: user.email,
                role: user.role
            }
        });

    } catch (error) {
        res.status(500).json({
            message: "Login failed"
        });
    }
});

// User profile API
app.get("/api/profile", authenticateToken, async (req, res) => {
    try {
        const user = await User.findById(req.user.id)
            .select("-password");

        res.json(user);
    } catch (error) {
        res.status(500).json({
            message: "Unable to load profile"
        });
    }
});

// Admin login API
app.post("/api/admin/login", async (req, res) => {
    const { email, password } = req.body;

    if (
        !process.env.ADMIN_EMAIL ||
        !process.env.ADMIN_PASSWORD ||
        !process.env.JWT_SECRET
    ) {
        return res.status(503).json({
            message: "Admin configuration missing"
        });
    }

    if (
        email !== process.env.ADMIN_EMAIL ||
        password !== process.env.ADMIN_PASSWORD
    ) {
        return res.status(401).json({
            message: "Invalid admin credentials"
        });
    }

    const token = jwt.sign(
        { id: "admin", role: "admin" },
        process.env.JWT_SECRET,
        { expiresIn: "1d" }
    );

    res.json({
        message: "Admin login successful",
        token,
        role: "admin"
    });
});

// Admin users API
app.get(
    "/api/admin/users",
    authenticateToken,
    adminOnly,
    async (req, res) => {
        try {
            const users = await User.find()
                .select("-password");

            res.json(users);
        } catch (error) {
            res.status(500).json({
                message: "Unable to fetch users"
            });
        }
    }
);

// Demo accident prediction API
app.post("/api/predict", authenticateToken, (req, res) => {
    const {
        weather,
        road,
        traffic,
        speed,
        visibility
    } = req.body;

    const values = [weather, road, traffic, speed, visibility];

    if (
        values.some(value =>
            value === undefined ||
            value === null ||
            !Number.isFinite(Number(value))
        ) ||
        !["0", "1", "2"].includes(String(weather)) ||
        !["0", "1", "2"].includes(String(road)) ||
        !["0", "1", "2"].includes(String(traffic)) ||
        Number(speed) < 0 ||
        Number(speed) > 250 ||
        Number(visibility) < 0 ||
        Number(visibility) > 10000
    ) {
        return res.status(400).json({
            message: "Invalid prediction inputs"
        });
    }

    let score = 0;

    if (Number(weather) === 1) score += 2;
    if (Number(weather) === 2) score += 3;

    if (Number(road) === 1) score += 2;
    if (Number(road) === 2) score += 3;

    if (Number(traffic) === 1) score += 1;
    if (Number(traffic) === 2) score += 2;

    if (Number(speed) > 100) score += 3;
    else if (Number(speed) > 60) score += 1;

    if (Number(visibility) < 200) score += 3;
    else if (Number(visibility) < 500) score += 2;

    let risk = "LOW";

    if (score >= 8) {
        risk = "HIGH";
    } else if (score >= 4) {
        risk = "MEDIUM";
    }

    res.json({
        message: "Demo prediction completed",
        risk,
        score,
        note: "Rule-based demo, not a trained ML prediction"
    });
});

// Server
const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
