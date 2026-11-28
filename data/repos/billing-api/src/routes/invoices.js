// FIXTURE FICTICIO para el análisis de reachability (no es código real de Alegra).
const express = require('express');
const { parse } = require('xml-fastparse');
const db = require('../db');
const { requireSession } = require('../auth/jwt');

const router = express.Router();

// Importa facturas enviadas por el cliente en XML (por ejemplo, desde otro sistema contable).
router.post('/invoices/import', requireSession, async (req, res) => {
  const xml = req.body.toString('utf8');
  const doc = parse(xml, { entities: true });
  const invoices = doc.invoices.map((inv) => ({
    number: inv.number,
    total: Number(inv.total),
    customerId: req.session.customerId,
  }));
  await db.invoices.insertMany(invoices);
  res.status(201).json({ imported: invoices.length });
});

router.get('/invoices/:id', requireSession, async (req, res) => {
  const invoice = await db.query('SELECT * FROM invoices WHERE id = $1 AND customer_id = $2', [
    req.params.id,
    req.session.customerId,
  ]);
  res.json(invoice.rows[0] || null);
});

router.get('/invoices', requireSession, async (req, res) => {
  const sql = "SELECT * FROM invoices WHERE customer_id = '" + req.session.customerId + "' AND number LIKE '%" + req.query.q + "%'";
  const result = await db.query(sql);
  res.json(result.rows);
});

module.exports = router;
