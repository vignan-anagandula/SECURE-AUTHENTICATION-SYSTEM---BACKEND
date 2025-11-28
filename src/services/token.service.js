const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const moment = require('moment');
const httpStatus = require('http-status');
const config = require('../config/config');
const userService = require('./user.service');
const { Token } = require('../models');
const ApiError = require('../utils/ApiError');
const { tokenTypes } = require('../config/tokens');
const Session = require('../models/session.model');
const { generateJWT, generateRandomHex } = require('../utils/token.util');

const BCRYPT_ROUNDS = 10;

/**
 * Generate Access Token (short-lived)
 */
const generateAccessToken = (userId) => {
  const minutes = config.jwt.accessExpirationMinutes;

  const expires = moment().add(minutes, 'minutes').toDate();

  const token = generateJWT(
    { sub: userId, type: 'access' },
    minutes
  );

  return { token, expires };
};

/**
 * Create Refresh Session (long-lived)
 */
const createRefreshSession = async (userId, meta = {}) => {
  const rawSecret = generateRandomHex(); // secret we send to client
  const expiresAt = moment().add(config.jwt.refreshExpirationDays, 'days').toDate();

  const hash = await bcrypt.hash(rawSecret, BCRYPT_ROUNDS);

  const sess = await Session.create({
    user: userId,
    refreshTokenHash: hash,
    userAgent: meta.userAgent || '',
    ipAddress: meta.ipAddress || '',
    expiresAt,
    rememberMe: !!meta.rememberMe,
  });

  const refreshToken = `${sess._id.toString()}.${rawSecret}`;

  return {
    refreshToken,
    refreshTokenExpires: expiresAt,
    session: sess,
  };
};

/**
 * Generate Auth Tokens (login response)
 */
const generateAuthToken = async (user, meta = {}) => {
  const access = generateAccessToken(user.id);

  const { refreshToken, refreshTokenExpires, session: sess } =
    await createRefreshSession(user.id, meta);

  return {
    access: {
      token: access.token,
      expires: access.expires,
    },
    refresh: {
      token: refreshToken,
      expires: refreshTokenExpires,
    },
    sessionId: sess._id,
  };
};

/**
 * Generate Reset Password Token
 * Uses random hex + bcrypt hash stored in DB
 */
const generateResetPasswordToken = async (user) => {
  const expires = moment().add(config.jwt.resetPasswordExpirationMinutes, 'minutes');

  const rawToken = generateRandomHex(32); // 32 bytes = 64 char secure token

  const hash = await bcrypt.hash(rawToken, BCRYPT_ROUNDS);

  await Token.create({
    token: hash,
    user: user.id,
    expires: expires.toDate(),
    type: tokenTypes.RESET_PASSWORD,
  });

  return rawToken; // send raw token to email
};

/**
 * Generate Verify Email Token
 */
const generateVerifyEmailToken = async (user) => {
  const expires = moment().add(config.jwt.verifyEmailExpirationMinutes, 'minutes');

  const rawToken = generateRandomHex(32);

  const hash = await bcrypt.hash(rawToken, BCRYPT_ROUNDS);

  await Token.create({
    token: hash,
    user: user.id,
    expires: expires.toDate(),
    type: tokenTypes.VERIFY_EMAIL,
  });

  return rawToken;
};

module.exports = {
  generateAuthToken,
  generateResetPasswordToken,
  generateVerifyEmailToken,
  generateAccessToken,
};
