const Joi = require('joi');
const { password } = require('./custom.validation');

const register = {
  body: Joi.object()
    .keys({
      name: Joi.string().required(),
      email: Joi.string().email(),
      password: Joi.string().min(6),
      phoneNumber: Joi.string().pattern(/^[0-9]{10,15}$/),
    })
    .xor('email', 'phoneNumber') // either email or phoneNumber required
    .with('email', 'password'), // if email used, password required
};

const login = {
  body: Joi.object().keys({
    email: Joi.string().email(),
    password: Joi.string().min(6),
    phoneNumber: Joi.string().pattern(/^[0-9]{10,15}$/),
  })
  .xor('email', 'phoneNumber') // either email or phoneNumber required
  .with('email', 'password'), // if email used, password required
};

const logout = {
  body: Joi.object().keys({
    refreshToken: Joi.string().required(),
  }),
};

const refreshTokens = {
  body: Joi.object().keys({
    refreshToken: Joi.string().optional(),
  }),
};


const forgotPassword = {
  body: Joi.object().keys({
    email: Joi.string().email().required(),
  }),
};

const resetPassword = {
  query: Joi.object().keys({
    token: Joi.string().required(),
  }),
  body: Joi.object().keys({
    password: Joi.string().required().custom(password),
  }),
};

const verifyEmail = {
  query: Joi.object().keys({
    token: Joi.string().required(),
  }),
};

module.exports = {
  register,
  login,
  logout,
  refreshTokens,
  forgotPassword,
  resetPassword,
  verifyEmail,
};
