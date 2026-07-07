/** @type {import('next').NextConfig} */
const nextConfig = {
  // Go binary'sinin servis ettiği statik çıktı (frontend/out) için export modu.
  output: 'export',
  images: {
    unoptimized: true,
  },
}

export default nextConfig
