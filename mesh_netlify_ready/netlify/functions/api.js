// Netlify Function wrapper for the existing Express app (server.js)
// Routes: /api/* is rewritten to this function via netlify.toml

const serverless = require('serverless-http');
const { app, bootstrap } = require('../../server');

const handler = serverless(app, {
  // Fix for binary payloads if needed later (avatars are stored as data URLs, so not required)
});

let ready = false;

module.exports.handler = async (event, context) => {
  if (!ready) {
    await bootstrap();
    ready = true;
  }
  return handler(event, context);
};
