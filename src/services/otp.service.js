const httpStatus = require('http-status');
const ApiError = require('../utils/ApiError');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Otp = require('../models/otp.model');
const User = require('../models/user.model');


const sendOTPtoPhoneNumber = async (phoneNumber, purpose) => {
  if (!phoneNumber) {
    throw new Error("Phone number and purpose are required");
  }


  const otp = Math.floor(100000 + Math.random() * 900000).toString();

  
  const otpHash = await bcrypt.hash(otp, 10);

  
  await Otp.findOneAndUpdate(
    { phoneNumber },
    { otpHash, purpose, createdAt: new Date() },
    { upsert: true, new: true }
  );


  console.log(` OTP ${otp} generated for ${purpose} on ${phoneNumber}`);


  return otp;
};
const verifyOtp = async (phoneNumber, otp, purpose,name) => {
  const otpRecord = await Otp.findOne({ phoneNumber });
  if (!otpRecord) throw new Error("OTP not found or expired");

  const isMatch = await bcrypt.compare(otp, otpRecord.otpHash);
  if (!isMatch) throw new Error("Invalid OTP");

  let user = await User.findOne({ phoneNumber });

  if (purpose === 'signup') {
    console.log("entered the pupose block for signup ");
    if (user) throw new Error("User already exists");
    user = await User.create({
      name,
      phoneNumber,
      authMethod: "phone",
      isPhoneVerified: true
    });
  }

  if (purpose === 'login') {
    if (!user) throw new Error("User not found");
  }

  const token = jwt.sign(
    { id: user._id, phoneNumber: user.phoneNumber },
    process.env.JWT_SECRET,
    { expiresIn: '1h' }
  );

  await Otp.deleteOne({ phoneNumber }); // cleanup

  return { user, token };
};


module.exports = {
    sendOTPtoPhoneNumber,
    verifyOtp,
};