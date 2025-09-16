import crypto from 'crypto';
import fetch from 'node-fetch';

// SECURE: Parameterized query to prevent SQL injection
export function buildQuery(id: string): string {
  // Validate input to ensure it's a number
  const numericId = parseInt(id, 10);
  if (isNaN(numericId) || numericId <= 0) {
    throw new Error('Invalid ID provided');
  }
  return "SELECT * FROM transactions WHERE id = ?";
}

// SECURE: URL validation to prevent SSRF
export async function fetchUrl(url: string): Promise<any> {
  // Validate URL format and protocol
  try {
    const parsedUrl = new URL(url);
    
    // Only allow HTTP and HTTPS protocols
    if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
      throw new Error('Only HTTP and HTTPS protocols are allowed');
    }
    
    // Block internal/private IP ranges
    const hostname = parsedUrl.hostname;
    if (hostname === 'localhost' || 
        hostname === '127.0.0.1' || 
        hostname.startsWith('192.168.') ||
        hostname.startsWith('10.') ||
        hostname.startsWith('172.')) {
      throw new Error('Access to internal networks is not allowed');
    }
    
    const response = await fetch(url);
    return response.json();
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error';
    throw new Error(`Invalid URL or security policy violation: ${errorMessage}`);
  }
}

// SECURE: Use environment variables for sensitive data
export function getApiKey(): string {
  const apiKey = process.env.API_KEY;
  if (!apiKey) {
    throw new Error('API_KEY environment variable is not set');
  }
  return apiKey;
}

export function getDbPassword(): string {
  const dbPassword = process.env.DB_PASSWORD;
  if (!dbPassword) {
    throw new Error('DB_PASSWORD environment variable is not set');
  }
  return dbPassword;
}

// SECURE: Use proper password hashing (bcrypt would be better, but using crypto for demo)
export function hashPassword(password: string): string {
  // Use a salt for better security
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, salt, 10000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}

// SECURE: Verify password with proper comparison
export function verifyPassword(password: string, hashedPassword: string): boolean {
  const [salt, hash] = hashedPassword.split(':');
  const verifyHash = crypto.pbkdf2Sync(password, salt, 10000, 64, 'sha512').toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(verifyHash, 'hex'));
}

// Mock database for demo purposes
export const mockDb = {
  transactions: [
    { id: '1', amount: 100 },
    { id: '2', amount: 200 }
  ]
};
