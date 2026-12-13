// Shared configuration
module.exports = {
  jwtSecret: 'secret123',
  aws: {
    accessKeyId: '@@BW:AWS_KEY_ID@@',
    region: 'ap-northeast-2',
  },
  // Firebase web config is shipped to browsers on purpose.
  firebase: {
    apiKey: '@@BW:GOOGLE_WEB_KEY@@',
    authDomain: 'shoplite-prod.firebaseapp.com',
    projectId: 'shoplite-prod',
  },
};
