import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  async rewrites() {
    return [
      {
        source: '/api/scan',
        destination: 'http://localhost:5000/scan',
      },
    ];
  },
};

export default nextConfig;
