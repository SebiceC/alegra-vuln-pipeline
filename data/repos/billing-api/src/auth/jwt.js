// FIXTURE FICTICIO para el análisis de reachability (no es código real de Alegra).
const jwt = require('jwt-lite');

function requireSession(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const claims = jwt.verify(token, process.env.JWT_PUBLIC_KEY);
  if (!claims) {
    return res.status(401).end();
  }
  req.session = { customerId: claims.sub };
  return next();
}

module.exports = { requireSession };
