const API = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1';

export async function request(path: string, token: string) {
  const res = await fetch(`${API}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error(`API request failed: ${res.status}`);
  return res.json();
}
