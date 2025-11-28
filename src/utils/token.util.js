const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const moment = require('moment');
const config = require('../config/config');


const generateJWT = (payload, expiresMinutes, secret = config.jwt.secret) => {
    
    const now = moment();
    const exp = now.clone().add(expiresMinutes, 'minutes').unix();
  const p = {
    ...payload,
    iat: now.unix(),
    exp,
  };
  return  jwt.sign(p, secret);



};


const generateRandomHex = (size =48) => crypto.randomBytes(size).toString('hex');

module.exports = {
    generateJWT,
    generateRandomHex
}