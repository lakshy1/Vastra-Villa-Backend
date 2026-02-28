import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import nodemailer from "nodemailer";
import User from "../models/User.js";

// ── email transporter ──────────────────────────────────────
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.MAIL_USER,
    pass: process.env.MAIL_PASS,
  },
});

// ── helpers ────────────────────────────────────────────────
const generateOtp = () =>
  Math.floor(100000 + Math.random() * 900000).toString();

const generateToken = (id) =>
  jwt.sign({ id }, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES_IN,
  });

const sendOtpEmail = (email, otp) =>
  transporter.sendMail({
    from: `"VastraVilla" <${process.env.MAIL_USER}>`,
    to: email,
    subject: "Your OTP Code",
    html: `<h2>Your OTP is: <b style="color:#4F46E5">${otp}</b></h2>
           <p>Valid for 10 minutes. Do not share it.</p>`,
  });

// ── SEND OTP ───────────────────────────────────────────────
export const sendOtp = async (req, res) => {
  try {
    const { email } = req.body;

    if (!email) {
      return res.status(400).json({ success: false, message: "Email is required" });
    }

    // block if already fully registered
    const existingUser = await User.findOne({ email, isEmailVerified: true, name: { $ne: null } });
    if (existingUser) {
      return res.status(400).json({ success: false, message: "Email already registered. Please login." });
    }

    const otp = generateOtp();
    const hashedOtp = await bcrypt.hash(otp, 10);
    const otpExpiry = new Date(Date.now() + 10 * 60 * 1000); // 10 mins

    await User.findOneAndUpdate(
      { email },
      { otp: hashedOtp, otpExpiry, isEmailVerified: false },
      { upsert: true, new: true }
    );

    await sendOtpEmail(email, otp);

    return res.status(200).json({ success: true, message: "OTP sent to your email" });
  } catch (error) {
    return res.status(500).json({ success: false, message: error.message });
  }
};

// ── VERIFY OTP ─────────────────────────────────────────────
export const verifyOtp = async (req, res) => {
  try {
    const { email, otp } = req.body;

    if (!email || !otp) {
      return res.status(400).json({ success: false, message: "Email and OTP are required" });
    }

    const user = await User.findOne({ email });
    if (!user) {
      return res.status(400).json({ success: false, message: "Please request an OTP first" });
    }

    if (user.otpExpiry < Date.now()) {
      return res.status(400).json({ success: false, message: "OTP expired. Please request a new one" });
    }

    const isMatch = await bcrypt.compare(otp, user.otp);
    if (!isMatch) {
      return res.status(400).json({ success: false, message: "Invalid OTP" });
    }

    // mark verified and clear otp fields
    await User.findByIdAndUpdate(user._id, {
      isEmailVerified: true,
      $unset: { otp: "", otpExpiry: "" },
    });

    return res.status(200).json({ success: true, message: "Email verified successfully" });
  } catch (error) {
    return res.status(500).json({ success: false, message: error.message });
  }
};

// ── REGISTER ───────────────────────────────────────────────
export const register = async (req, res) => {
  try {
    const { name, phone, email, password } = req.body;

    if (!name || !phone || !email || !password) {
      return res.status(400).json({ success: false, message: "All fields are required" });
    }

    const user = await User.findOne({ email });

    if (!user || !user.isEmailVerified) {
      return res.status(400).json({ success: false, message: "Please verify your email first" });
    }

    if (user.name) {
      return res.status(400).json({ success: false, message: "Already registered. Please login." });
    }

    const phoneTaken = await User.findOne({ phone, email: { $ne: email } });
    if (phoneTaken) {
      return res.status(400).json({ success: false, message: "Phone number already in use" });
    }

    user.name = name;
    user.phone = phone;
    user.password = password; // auto hashed by pre-save hook
    await user.save();

    const token = generateToken(user._id);

    return res.status(201).json({
      success: true,
      message: "Registration successful",
      token,
      user: { id: user._id, name: user.name, email: user.email, phone: user.phone },
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: error.message });
  }
};

// ── LOGIN ──────────────────────────────────────────────────
export const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, message: "Email and password are required" });
    }

    const user = await User.findOne({ email, isEmailVerified: true, name: { $ne: null } });
    if (!user) {
      return res.status(401).json({ success: false, message: "Invalid credentials" });
    }

    const isPasswordValid = await user.comparePassword(password);
    if (!isPasswordValid) {
      return res.status(401).json({ success: false, message: "Invalid credentials" });
    }

    const token = generateToken(user._id);

    return res.status(200).json({
      success: true,
      message: "Login successful",
      token,
      user: { id: user._id, name: user.name, email: user.email, phone: user.phone },
    });
  } catch (error) {
    return res.status(500).json({ success: false, message: error.message });
  }
};