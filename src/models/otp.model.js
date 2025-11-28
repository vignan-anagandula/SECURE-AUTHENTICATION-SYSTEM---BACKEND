const mongoose = require('mongoose');
const crypto = require('crypto');

const otpSchema = new mongoose.Schema({

    phoneNumber : {
        type: String,
        required: true, 
        index: true,    
    },
    otpHash: {
        type: String,
        required: true,
        index:true,
    },
    
    purpose: {
        type: String,
        required: false,
        enum: ['signup', 'login' ],
    },
    createdAt: {
        type: Date,
        default: Date.now,
        expires: 120, // OTP expires in 2 minutes
    },

});

otpSchema.statics.generateOtpEntry  = async function(phoneNumber,otp , purpose) {
     
    const otpHash = await crypto.createHash('sha256').update(otp).digest('hex');
    const otpEntry = await this.create({ phoneNumber, otpHash, purpose });
    return otpEntry;
}

module.exports = mongoose.model('Otp', otpSchema);

