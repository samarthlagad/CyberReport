import { useEffect, useState } from "react";

const API = "http://127.0.0.1:5000/api";

export default function App() {
  const [status, setStatus] = useState("Checking...");
  const [incidents, setIncidents] = useState([]);
  const [error, setError] = useState("");
  const [form, setForm] = useState({
    title: "",
    incident_type: "Phishing",
    description: "",
    impact: 2,
    urgency: 2,
  });

  async function loadData() {
    setError("");
    try {
      const h = await fetch(`${API}/health`);
      const hData = await h.json();
      setStatus(hData.status || "online");

      const res = await fetch(`${API}/incidents`);
      const data = await res.json();
      setIncidents(data.incidents || []);
    } catch {
      setStatus("offline");
      setError("Cannot reach Flask backend at http://127.0.0.1:5000");
    }
  }

  useEffect(() => {
    loadData();
  }, []);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    try {
      const res = await fetch(`${API}/incidents`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...form,
          impact: Number(form.impact),
          urgency: Number(form.urgency),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(JSON.stringify(data.errors || data.error || data));
        return;
      }
      setForm({ title: "", incident_type: "Phishing", description: "", impact: 2, urgency: 2 });
      loadData();
    } catch {
      setError("Failed to create incident.");
    }
  }

  async function handleDelete(id) {
    await fetch(`${API}/incidents/${id}`, { method: "DELETE" });
    loadData();
  }

  return (
    <div style={{ maxWidth: 900, margin: "2rem auto", fontFamily: "system-ui, sans-serif", padding: "0 1rem" }}>
      <h1>CyberReport</h1>
      <p>Backend status: <strong>{status}</strong></p>
      {error && <p style={{ color: "crimson" }}>{error}</p>}

      <form onSubmit={handleSubmit} style={{ display: "grid", gap: "0.75rem", marginBottom: "2rem", padding: "1rem", border: "1px solid #ddd", borderRadius: 8 }}>
        <h3>Report New Incident</h3>
        <input
          placeholder="Title"
          required
          value={form.title}
          onChange={(e) => setForm({ ...form, title: e.target.value })}
        />
        <select
          value={form.incident_type}
          onChange={(e) => setForm({ ...form, incident_type: e.target.value })}
        >
          <option>Phishing</option>
          <option>Malware</option>
          <option>Ransomware</option>
          <option>DDoS</option>
          <option>Data breach</option>
          <option>Unauthorized Access</option>
          <option>Other</option>
        </select>
        <textarea
          placeholder="Description"
          value={form.description}
          onChange={(e) => setForm({ ...form, description: e.target.value })}
        />
        <div style={{ display: "flex", gap: "1rem" }}>
          <label>
            Impact (1-4):{" "}
            <input type="number" min="1" max="4" value={form.impact} onChange={(e) => setForm({ ...form, impact: e.target.value })} />
          </label>
          <label>
            Urgency (1-4):{" "}
            <input type="number" min="1" max="4" value={form.urgency} onChange={(e) => setForm({ ...form, urgency: e.target.value })} />
          </label>
        </div>
        <button type="submit">Create Incident</button>
      </form>

      <h3>Incidents ({incidents.length})</h3>
      {incidents.map((inc) => (
        <div key={inc.id} style={{ border: "1px solid #ddd", borderRadius: 8, padding: "1rem", marginBottom: "0.75rem" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <strong>{inc.title}</strong>
            <span>{inc.severity} | {inc.status}</span>
          </div>
          <p style={{ margin: "0.5rem 0" }}>{inc.description}</p>
          <small>{inc.incident_code} · {inc.incident_type}</small>
          <div style={{ marginTop: "0.5rem" }}>
            <button onClick={() => handleDelete(inc.id)}>Delete</button>
          </div>
        </div>
      ))}
    </div>
  );
}