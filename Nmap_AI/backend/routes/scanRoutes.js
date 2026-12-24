const express = require('express');
const { runScan, listTools } = require('../controllers/scanController');
const { rateLimiter } = require('../utils/rateLimiter');
const router = express.Router();

// Apply rate limiting to scan routes
router.use(rateLimiter);

router.get('/tools', listTools);
router.post('/', runScan);

module.exports = router;
