/** @type {import('next').NextConfig} */
const backendUrl = process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000';

const nextConfig = {
  reactStrictMode: true,
  swcMinify: true,
  async rewrites() {
    // On Vercel, vercel.json handles /api/* -> api/index.py routing directly.
    if (process.env.VERCEL) {
      return [];
    }
    return [
      { source: '/api/:path*', destination: `${backendUrl}/api/:path*` },
      { source: '/health', destination: `${backendUrl}/health` },
      { source: '/metrics', destination: `${backendUrl}/metrics` },
      { source: '/docs', destination: `${backendUrl}/docs` },
      { source: '/openapi.json', destination: `${backendUrl}/openapi.json` },
    ];
  },
};

export default nextConfig;
