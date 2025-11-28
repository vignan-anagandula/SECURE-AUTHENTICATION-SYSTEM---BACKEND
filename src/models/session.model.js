const mongoose = require('mongoose');

const { toJSON } =require('./plugins');
const { User } = require('.');


const sessionSchema =  mongoose.Schema(
    {
      user: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'User', required : true},
    
    refreshTokenHash: {type:String, required:true},

    userAgent: {type:String},
    ipAddress: {type:String},

    expiresAt: {type:Date, required:true},

    revokedAt: {type:Date},
    replacedByToken: {type:mongoose.Schema.Types.ObjectId, ref: 'Session', default:null},

    rememberMe: {type:Boolean, default:false},

      },
      {
        timestamps: true,
      }
    );

sessionSchema.index({ user: 1 });
sessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

sessionSchema.plugin(toJSON);

module.exports = mongoose.model('Session', sessionSchema);