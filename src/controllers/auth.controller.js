const httpStatus = require('http-status');
const catchAsync = require('../utils/catchAsync');
const { authService, userService, tokenService, emailService, otpService } = require('../services');

const cookieOptions = (expires)=>({
    httpOnly:true,
    secure:process.env.NODE_ENV === 'production',
    sameSite : 'strict',
    expires,
    path: '/'
  });

const register = catchAsync(async (req, res) => {
  const { name,email, password, phoneNumber} = req.body;
   
  if(!email && !phoneNumber){
    return res.status(httpStatus.BAD_REQUEST).send({message: 'Email or Phone number is required'});
  }

  if(phoneNumber){
    const existingUser = await userService.getUserByPhoneNumber(phoneNumber);
    if(existingUser){
      return res.status(httpStatus.BAD_REQUEST).send({message: 'Phone number already taken'});
    }
    
  
    req.body.authMethod = 'phone';
    req.body.isPhoneVerified = false;
    purpose='signup'

    const otp = await otpService.sendOTPtoPhoneNumber(phoneNumber,purpose);
    return res.status(httpStatus.OK).send({message: 'OTP sent to phone number', otp: otp});

  }

  if(email){
    const existingUser = await userService.getUserByEmail(email);
    if(existingUser){
      return res.status(httpStatus.BAD_REQUEST).send({message: 'Email already taken'});
    }

    req.body.authMethod = 'email';
    req.body.isEmailVerified = false;

    const user = await userService.createUser(req.body);
    const meta = { userAgent: req.get('user-agent'), ipAddress: req.ip };
    const tokens = await tokenService.generateAuthToken(user,meta);

    res.cookie('refreshToken', tokens.refresh.token, cookieOptions(tokens.refresh.expires));

return res.status(httpStatus.CREATED).send({
  message: 'User registered successfully. Please verify your email.',
  user,
  access: tokens.access,
});
  }

    return res.status(httpStatus.BAD_REQUEST).send({ message: 'Missing required fields.' });

});

const login = catchAsync(async (req, res) => {
  const { email, password, phoneNumber } = req.body;
  if(!email && !phoneNumber){
    return res.status(httpStatus.BAD_REQUEST).send({message: 'Email or Phone number is required'});
  }
  if(phoneNumber){
    const otp = await otpService.sendOTPtoPhoneNumber(phoneNumber);
    return res.status(httpStatus.OK).send({message: 'OTP sent to phone number', otp: otp});
  }
  const user = await authService.loginUserWithEmailAndPassword(email, password);

  const meta = {userAgent: req.get('user-agent'), ipAddress:req.ip};
  const tokens = await tokenService.generateAuthToken(user, meta);

  //refresh token as http only cookie
  res.cookie('refreshToken', tokens.refresh.token,cookieOptions(tokens.refresh.expires));
  
  res.status(httpStatus.OK).send({
    user,
    access:tokens.access,

  })
});

const logout = catchAsync(async (req, res) => {
 const refreshToken = req.cookies?.refreshToken || req.body?.refreshToken;

await authService.logout(refreshToken);

// remove cookie
res.clearCookie('refreshToken', { path: '/' });

res.status(httpStatus.NO_CONTENT).send();
});

const refreshTokens = catchAsync(async (req, res) => {
  const refreshToken = req.cookies?.refreshToken || req.body?.refreshToken;
const meta = { userAgent: req.get('user-agent'), ipAddress: req.ip };

const tokens = await authService.refreshAuth(refreshToken, meta);

// rotate refresh token
res.cookie('refreshToken', tokens.refresh.token, cookieOptions(tokens.refresh.expires));

res.send({ access: tokens.access });

});

const forgotPassword = catchAsync(async (req, res) => {
  const resetPasswordToken = await tokenService.generateResetPasswordToken(req.body.email);
  await emailService.sendResetPasswordEmail(req.body.email, resetPasswordToken);
  res.status(httpStatus.NO_CONTENT).send();
});

const resetPassword = catchAsync(async (req, res) => {
  await authService.resetPassword(req.query.token, req.body.password);
  res.status(httpStatus.NO_CONTENT).send();
});

const sendVerificationEmail = catchAsync(async (req, res) => {
  const verifyEmailToken = await tokenService.generateVerifyEmailToken(req.user);
  await emailService.sendVerificationEmail(req.user.email, verifyEmailToken);
  res.status(httpStatus.NO_CONTENT).send();
});

const verifyEmail = catchAsync(async (req, res) => {
  await authService.verifyEmail(req.query.token);
  res.status(httpStatus.NO_CONTENT).send();
});

const verifyPhoneOtpforLogin = catchAsync(async (req, res) => {

  try{
  const { phoneNumber, otp } = req.body;

  if(!phoneNumber || !otp) {
    return res.status(httpStatus.BAD_REQUEST).send({message: 'Phone number and OTP are required'});
  }

const purpose = 'login';

const { user, token} = await otpService.verifyOtp(phoneNumber, otp, purpose);

return res.status(200).json({
      message: "Login successful",
      user,
      token,
    });

  }catch(error){
    return res.status(httpStatus.UNAUTHORIZED).send({message: error.message});
  }

});

const verifyPhoneOtpforsignup =catchAsync(async (req, res) => {
try{
  const {name, phoneNumber,otp} = req.body;
  
  if(!name || !phoneNumber || !otp ) {
    return res.status(httpStatus.BAD_REQUEST).send({message: 'Phone number and OTP and name are required'});
  } 
  const purpose = 'signup';
  
  const { user, token} = await otpService.verifyOtp(phoneNumber, otp, purpose, name);


  return res.status(200).json({
      message: "Signup successful",
      user,
      token,
    });
  }catch(error){
    return res.status(httpStatus.UNAUTHORIZED).send({message: error.message});
  }
});

module.exports = {
  register,
  login,
  logout,
  refreshTokens,
  forgotPassword,
  resetPassword,
  sendVerificationEmail,
  verifyEmail,
  verifyPhoneOtpforLogin,
  verifyPhoneOtpforsignup,
};
