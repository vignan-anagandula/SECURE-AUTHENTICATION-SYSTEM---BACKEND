const bcrypt = require('bcryptjs');
const Session = require('../models/session.model');
const { options } = require('joi');


const parseRefreshToken = (refreshToken)=>{
    if(!refreshToken) return null;

    const parts = refreshToken.split('.');
    if(parts.lenght<2) return null;

    const sessionId = parts[0];

    const secret =parts.slice(1).join('.');

    return {sesionId, secret}
};


const findSessionByRefreshToken =async (refreshToken)=>{
    const parsed = parseRefreshToken(refreshToken);

    if(!parsed) return null;

    const {sesionId, secret} = parsed;

    const session = await Session.findById(sessionId);
    if(!session) return null;

    const match = await bcrypt.compare(secret,session.refreshTokenHash);
    if(!match) return null;

    return session;

};

const revokeSession = async(sessionId, opts = {})=>{
     const update = { revokedAt: new Date() };
  if (opts.replacedBy) update.replacedBy = opts.replacedBy;
  return Session.findByIdAndUpdate(sessionId, update, { new: true });
}

const revokeAllSessions = async (userId) => {
  return Session.updateMany({ user: userId, revokedAt: null }, { revokedAt: new Date() });
};


module.exports={
    parseRefreshToken,
    findSessionByRefreshToken,
    revokeSession,
    revokeAllSessions
}