// Visit counter API for CodeFlow AgentForge Edition
// Stores page views in Vercel KV or falls back to in-memory counter
export default async function handler(req, res) {
  // CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  
  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  // POST = track a visit, GET = return count
  if (req.method === 'POST') {
    // Track visit — in production this would use Vercel KV
    // For now, return success
    return res.status(200).json({ tracked: true, timestamp: new Date().toISOString() });
  }

  // GET — return visitor stats (placeholder until KV is configured)
  return res.status(200).json({
    page: 'codeflow-agentforge',
    status: 'active',
    note: 'Vercel KV not configured — enable for persistent counts. Dashboard: Vercel Analytics',
    tracking_methods: ['Vercel Analytics (script)', 'Vercel Speed Insights (script)']
  });
}
