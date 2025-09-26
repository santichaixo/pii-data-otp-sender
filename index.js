const AWS = require('aws-sdk');
const b64 = require('base64-js');
const encryptionSdk = require('@aws-crypto/client-node');
const nodemailer = require("nodemailer");

// Configure the encryption SDK client with the KMS key from the environment variables.
const { encrypt, decrypt } = encryptionSdk.buildClient(encryptionSdk.CommitmentPolicy.REQUIRE_ENCRYPT_ALLOW_DECRYPT);
const generatorKeyId = process.env.KEY_ALIAS;
const keyIds = [ process.env.KEY_ARN ];
const keyring = new encryptionSdk.KmsKeyringNode({ generatorKeyId, keyIds });

// Configure email transporter
const transporter = nodemailer.createTransport({
  host: "smtp.office365.com",
  port: 587,
  secure: false,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

// Email templates for different trigger sources
const getEmailTemplate = (triggerSource, code, userAttributes) => {
  const name = userAttributes.name || userAttributes.email.split('@')[0];
  
  switch(triggerSource) {
    case 'CustomEmailSender_SignUp':
      return {
        subject: 'ยืนยันการสมัครสมาชิก - Verification Code',
        html: `
          <h2>ยินดีต้อนรับ ${name}!</h2>
          <p>ขอบคุณที่สมัครสมาชิกกับเรา</p>
          <p>รหัสยืนยันของคุณคือ: <strong style="font-size: 24px; color: #007bff;">${code}</strong></p>
          <p>กรุณาใส่รหัสนี้เพื่อยืนยันการสมัครสมาชิก</p>
          <p>รหัสนี้จะหมดอายุใน 24 ชั่วโมง</p>
        `
      };
      
    case 'CustomEmailSender_ResendCode':
      return {
        subject: 'รหัสยืนยันใหม่ - New Verification Code',
        html: `
          <h2>สวัสดี ${name}</h2>
          <p>รหัสยืนยันใหม่ของคุณคือ: <strong style="font-size: 24px; color: #007bff;">${code}</strong></p>
          <p>กรุณาใส่รหัสนี้เพื่อดำเนินการต่อ</p>
          <p>รหัสนี้จะหมดอายุใน 24 ชั่วโมง</p>
        `
      };
      
    case 'CustomEmailSender_ForgotPassword':
      return {
        subject: 'รีเซ็ตรหัสผ่าน - Reset Password Code',
        html: `
          <h2>สวัสดี ${name}</h2>
          <p>คุณได้ขอรีเซ็ตรหัสผ่าน</p>
          <p>รหัสสำหรับรีเซ็ตรหัสผ่านของคุณคือ: <strong style="font-size: 24px; color: #dc3545;">${code}</strong></p>
          <p>กรุณาใส่รหัสนี้เพื่อตั้งรหัสผ่านใหม่</p>
          <p>รหัสนี้จะหมดอายุใน 1 ชั่วโมง</p>
          <p><em>หากคุณไม่ได้ขอรีเซ็ตรหัสผ่าน กรุณาเพิกเฉยต่ออีเมลนี้</em></p>
        `
      };
      
    case 'CustomEmailSender_UpdateUserAttribute':
      return {
        subject: 'ยืนยันการเปลี่ยนแปลงข้อมูล - Verify Attribute Change',
        html: `
          <h2>สวัสดี ${name}</h2>
          <p>คุณได้ขอเปลี่ยนแปลงข้อมูลในบัญชี</p>
          <p>รหัสยืนยันของคุณคือ: <strong style="font-size: 24px; color: #007bff;">${code}</strong></p>
          <p>กรุณาใส่รหัสนี้เพื่อยืนยันการเปลี่ยนแปลง</p>
          <p>รหัสนี้จะหมดอายุใน 24 ชั่วโมง</p>
        `
      };
      
    case 'CustomEmailSender_VerifyUserAttribute':
      return {
        subject: 'ยืนยันข้อมูลบัญชี - Verify Account Information',
        html: `
          <h2>สวัสดี ${name}</h2>
          <p>กรุณายืนยันข้อมูลบัญชีของคุณ</p>
          <p>รหัสยืนยันของคุณคือ: <strong style="font-size: 24px; color: #007bff;">${code}</strong></p>
          <p>กรุณาใส่รหัสนี้เพื่อยืนยันข้อมูล</p>
          <p>รหัสนี้จะหมดอายุใน 24 ชั่วโมง</p>
        `
      };
      
    case 'CustomEmailSender_AdminCreateUser':
      return {
        subject: 'บัญชีของคุณถูกสร้างแล้ว - Account Created',
        html: `
          <h2>ยินดีต้อนรับ ${name}!</h2>
          <p>บัญชีของคุณได้ถูกสร้างโดยผู้ดูแลระบบแล้ว</p>
          <p>รหัสผ่านชั่วคราวของคุณคือ: <strong style="font-size: 24px; color: #28a745;">${code}</strong></p>
          <p>กรุณาเข้าสู่ระบบและเปลี่ยนรหัสผ่านในการเข้าใช้งานครั้งแรก</p>
          <p><strong>อีเมล:</strong> ${userAttributes.email}</p>
          <p><em>เพื่อความปลอดภัย กรุณาเปลี่ยนรหัสผ่านหลังจากเข้าสู่ระบบ</em></p>
        `
      };
      
    case 'CustomEmailSender_AccountTakeOverNotification':
      return {
        subject: '🚨 แจ้งเตือนความปลอดภัยบัญชี - Security Alert',
        html: `
          <h2>แจ้งเตือนความปลอดภัย</h2>
          <p>สวัสดี ${name}</p>
          <p>เราตรวจพบกิจกรรมที่น่าสงสัยในบัญชีของคุณ</p>
          <p>รหัสยืนยันสำหรับการดำเนินการด้านความปลอดภัย: <strong style="font-size: 24px; color: #dc3545;">${code}</strong></p>
          <p><strong>หากคุณไม่ได้ดำเนินการนี้ กรุณาติดต่อฝ่ายสนับสนุนทันที</strong></p>
          <p>เวลา: ${new Date().toLocaleString('th-TH')}</p>
        `
      };
      
    default:
      return {
        subject: 'รหัสยืนยัน - Verification Code',
        html: `
          <h2>สวัสดี ${name}</h2>
          <p>รหัสยืนยันของคุณคือ: <strong style="font-size: 24px; color: #007bff;">${code}</strong></p>
          <p>กรุณาใส่รหัสนี้เพื่อดำเนินการต่อ</p>
        `
      };
  }
};

// Function to extract numeric code from decrypted string
// const extractNumericCode = (decryptedCode) => {
//   console.log("Decrypted code:", decryptedCode);
//   // Try to extract numeric characters only
//   const numericOnly = decryptedCode.replace(/[^0-9]/g, '');
  
//   // If we have at least 4 digits, take first 6 digits (or all if less than 6)
//   if (numericOnly.length >= 4) {
//     return numericOnly.substring(0, 6);
//   }
  
//   // If decrypted code looks like a simple numeric string already
//   if (/^\d{4,8}$/.test(decryptedCode.trim())) {
//     return decryptedCode.trim();
//   }
  
//   // Fallback: generate a random 6-digit code
//   return Math.floor(100000 + Math.random() * 900000).toString();
// };

exports.handler = async (event) => {
  console.log("Received event:", JSON.stringify(event, null, 2));

  // Decrypt the secret code using encryption SDK.
  
  if(event.request.code){
    let confirmationCode;

    try {
      // Set timeout for decrypt operation
      const timeoutPromise = new Promise((_, reject) => 
        setTimeout(() => reject(new Error('Decrypt timeout')), 5000)
      );
      
      const decryptPromise = decrypt(keyring, b64.toByteArray(event.request.code));
      
      const { plaintext, messageHeader } = await Promise.race([decryptPromise, timeoutPromise]);
      confirmationCode = plaintext.toString();

      // confirmationCode = rawDecrypted //extractNumericCode(rawDecrypted);
      console.log(`✅ Decrypted code for ${event.triggerSource} code: ${confirmationCode}`);
    } catch (error) {
      console.error("❌ Failed to decrypt code:", error.message);
      
      // Check if it's a permission error
      if (error.message.includes('AccessDeniedException')) {
        console.error("🔑 KMS Permission Error: Lambda role needs kms:Decrypt permission");
        throw new Error("KMS permission denied. Please check Lambda IAM role permissions.");
      }
      
      // For development/testing - use a simple code instead of the long encrypted string
      // plainTextCode = "123456"; // Simple fallback for testing
      console.warn("⚠️ Using fallback code due to decryption failure");
    }

    if (confirmationCode) {
      const email = event.request.userAttributes.email;
      const userAttributes = event.request.userAttributes;

      // Get appropriate email template based on trigger source
      const emailTemplate = getEmailTemplate(event.triggerSource, confirmationCode, userAttributes);

      try {
        // Send email using the configured transporter
        await transporter.sendMail({
          from: process.env.SMTP_USER,
          to: email,
          subject: emailTemplate.subject,
          html: emailTemplate.html,
          text: emailTemplate.html.replace(/<[^>]*>/g, '') // Strip HTML for text version
        });

        console.log(`📧 Email sent successfully to ${email} for ${event.triggerSource}`);
        
      } catch (error) {
        console.error("❌ Failed to send email:", error);
        throw error;
      }

      // Log the trigger source and action taken
      console.log(`✅ Processed ${event.triggerSource} for user: ${event.userName}`);
    }
  }

  return {
    version: "1",
    payload: {}
  };
};
