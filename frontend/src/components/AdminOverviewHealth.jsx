import { useEffect, useState } from 'react';

export default function AdminOverviewHealth({ apiUrl }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    let timer;
    const load = async () => {
      try {
        const token = localStorage.getItem('token');
        if (!token) throw new Error('Please log in again to check system health.');
        const response = await fetch(`${apiUrl}/system/health`, {
          headers: {Authorization: `Bearer ${token}`}, signal: controller.signal,
        });
        if (!response.ok) throw new Error(`Health check unavailable (HTTP ${response.status}).`);
        const body = await response.json();
        if (!body.checked_at || !body.status) throw new Error('Unexpected system health response.');
        if (active) { setData(body); setError(''); }
      } catch (err) {
        if (active && err.name !== 'AbortError') { setData(null); setError(err.message); }
      } finally {
        if (active) timer = setTimeout(load, 30000);
      }
    };
    load();
    return () => { active = false; controller.abort(); clearTimeout(timer); };
  }, [apiUrl]);
  const color = status => status === 'HEALTHY' ? 'text-green-400' :
    status === 'CRITICAL' ? 'text-red-400' : status === 'WARNING' ? 'text-yellow-300' : 'text-gray-400';
  return <div className="space-y-3 p-4 text-xs">
    <p className={color(data?.status)}>{error || (data ? `Overall: ${data.status}` : 'Checking system health…')}</p>
    {data && <>
      {[['API service', data.api], ['Database', data.database],
        ['Event listener', data.postgres_event_listener], ['Host resources', data.resources]].map(([name, component]) =>
        <div key={name} className="flex justify-between gap-3"><span className="text-gray-400">{name}</span>
          <span className={color(component?.status)} title={component?.message}>{component?.status || 'UNKNOWN'}</span></div>)}
      <p className="text-[10px] text-gray-500">Checked {new Date(data.checked_at).toLocaleString()}</p>
    </>}
  </div>;
}
