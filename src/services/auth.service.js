const httpStatus = require('http-status');
const tokenService = require('./token.service');
const userService = require('./user.service');
const ApiError = require('../utils/ApiError');
const sessionService = require('../services/session.service');
const moment = require('moment');

/**
 * Login
 */
const loginUserWithEmailAndPassword = async (email, password) => {
  const user = await userService.getUserByEmail(email);
  if (!user || !(await user.isPasswordMatch(password))) {
    throw new ApiError(httpStatus.UNAUTHORIZED, 'Incorrect email or password');
  }
  return user;
};

/**
 * Logout — revoke session
 */
const logout = async (refreshToken) => {
  if (!refreshToken) return;

  const sess = await sessionService.findSessionByRefreshToken(refreshToken);
  if (!sess) return;

  await sessionService.revokeSession(sess._id);
};

/**
 * Refresh Auth (Session-based rotation)
 */
const refreshAuth = async (refreshToken, meta = {}) => {
  if (!refreshToken) {
    throw new ApiError(httpStatus.UNAUTHORIZED, 'Refresh token missing');
  }

  const sess = await sessionService.findSessionByRefreshToken(refreshToken);
  if (!sess) {
    throw new ApiError(httpStatus.UNAUTHORIZED, 'Invalid refresh token');
  }

  if (sess.revokedAt) {
    await sessionService.revokeAllUserSessions(sess.user);
    throw new ApiError(httpStatus.UNAUTHORIZED, 'Session revoked — re-login required');
  }

  if (moment().isAfter(moment(sess.expiresAt))) {
    throw new ApiError(httpStatus.UNAUTHORIZED, 'Refresh token expired');
  }

  // ROTATION
  const {
    refreshToken: newRefreshToken,
    refreshTokenExpires,
    session: newSession,
  } = await tokenService.createRefreshSession(sess.user, {
    userAgent: meta.userAgent,
    ipAddress: meta.ipAddress,
    rememberMe: sess.rememberMe,
  });

  await sessionService.revokeSession(sess._id, { replacedBy: newSession._id });

  const access = tokenService.generateAccessToken(sess.user);

  return {
    access,
    refresh: {
      token: newRefreshToken,
      expires: refreshTokenExpires,
    },
    sessionId: newSession._id,
  };
};

/**
 * Reset password
 */
const resetPassword = async (resetToken, newPassword) => {
  const user = await tokenService.verifyResetPasswordToken(resetToken);
  if (!user) throw new ApiError(httpStatus.UNAUTHORIZED, 'Invalid token');

  await userService.updateUserById(user.id, { password: newPassword });
  await tokenService.deleteAllResetPasswordTokens(user.id);
};

/**
 * Verify email
 */
const verifyEmail = async (verifyToken) => {
  const user = await tokenService.verifyEmailToken(verifyToken);
  if (!user) throw new ApiError(httpStatus.UNAUTHORIZED, 'Invalid token');

  await userService.updateUserById(user.id, { isEmailVerified: true });
  await tokenService.deleteAllVerifyEmailTokens(user.id);
};

module.exports = {
  loginUserWithEmailAndPassword,
  logout,
  refreshAuth,
  resetPassword,
  verifyEmail,
};
