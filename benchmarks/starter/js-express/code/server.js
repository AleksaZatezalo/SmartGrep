const express = require('express');
const mysql = require('mysql');
const path = require('path');

const { runPing, runLookup } = require('./lib/net');

const app = express();
const db = mysql.createConnection({ host: 'localhost', user: 'app', database: 'shop' });
const REPORTS_DIR = path.join(__dirname, 'reports');
const REGIONS = new Set(['eu', 'us', 'apac']);

app.get('/orders', (req, res) => {
  const customer = req.query.customer;
  db.query("SELECT * FROM orders WHERE customer = '" + customer + "'", (err, rows) => {
    res.json(rows);
  });
});

app.get('/order', (req, res) => {
  const id = parseInt(req.query.id, 10);
  if (Number.isNaN(id)) {
    return res.status(400).end();
  }
  db.query('SELECT * FROM orders WHERE id = ' + id, (err, rows) => {
    res.json(rows);
  });
});

app.get('/report', (req, res) => {
  res.sendFile(path.join(REPORTS_DIR, req.query.name));
});

app.get('/regional-report', (req, res) => {
  const region = req.query.region;
  if (!REGIONS.has(region)) {
    return res.status(404).end();
  }
  res.sendFile(path.join(REPORTS_DIR, region + '.csv'));
});

app.get('/ping', (req, res) => {
  runPing(req.query.host, (out) => res.send(out));
});

app.get('/lookup', (req, res) => {
  runLookup(req.query.host, (out) => res.send(out));
});

app.get('/health', (req, res) => {
  runPing('localhost', (out) => res.send(out));
});

app.listen(3000);
