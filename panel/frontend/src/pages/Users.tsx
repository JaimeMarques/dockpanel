import { useState, useEffect } from "react";
import { Link, Navigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { api } from "../api";

interface User {
  id: string;
  email: string;
  role: string;
  created_at: string;
  site_count: number;
  database_count: number;
  mailbox_count: number;
  totp_enabled: boolean;
  package_id?: string | null;
  package_name?: string | null;
  quota_max_sites?: number | null;
  quota_max_databases?: number | null;
  quota_max_mailboxes?: number | null;
  quota_max_disk_mb?: number | null;
  quota_default_cpu_percent?: number | null;
  quota_default_memory_mb?: number | null;
}

interface HostingPackage {
  id: string;
  name: string;
  description?: string | null;
  max_sites?: number | null;
  max_databases?: number | null;
  max_mailboxes?: number | null;
  max_disk_mb?: number | null;
  default_cpu_percent?: number | null;
  default_memory_mb?: number | null;
  user_count: number;
  created_at: string;
}

// Blank input means "no limit" (null); anything else must be a non-negative integer.
function parseOptInt(v: string): number | null {
  const t = v.trim();
  if (!t) return null;
  const n = Number(t);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : null;
}

const optStr = (n?: number | null) => (n != null ? String(n) : "");

function LimitField({ id, label, value, onChange, placeholder }: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
}) {
  return (
    <div>
      <label htmlFor={id} className="block text-xs text-dark-300 mb-1">{label}</label>
      <input
        id={id}
        type="number"
        min={0}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="w-full px-3 py-1.5 border border-dark-500 rounded text-sm"
      />
    </div>
  );
}

export default function Users() {
  const { user: authUser } = useAuth();
  // Ahead of the loader effect: a redirect is an effect too, so a guard below it
  // lets the mount spend its requests on a 403 first.
  if (authUser?.role !== "admin") return <Navigate to="/" replace />;
  const [tab, setTab] = useState<"users" | "packages">("users");
  const [users, setUsers] = useState<User[]>([]);
  const [packages, setPackages] = useState<HostingPackage[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("user");
  const [createPackageId, setCreatePackageId] = useState("");
  const [creating, setCreating] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [editTarget, setEditTarget] = useState<string | null>(null);
  const [editRole, setEditRole] = useState("");
  const [message, setMessage] = useState({ text: "", type: "" });
  const [search, setSearch] = useState("");
  const [suspendingId, setSuspendingId] = useState<string | null>(null);
  const [resetPwTarget, setResetPwTarget] = useState<string | null>(null);
  const [resetPwValue, setResetPwValue] = useState("");
  const [resettingPw, setResettingPw] = useState(false);
  const [reset2faTarget, setReset2faTarget] = useState<string | null>(null);
  const [resetting2fa, setResetting2fa] = useState(false);

  // Quotas modal
  const [quotaTarget, setQuotaTarget] = useState<User | null>(null);
  const [qPkgId, setQPkgId] = useState("");
  const [qSites, setQSites] = useState("");
  const [qDbs, setQDbs] = useState("");
  const [qMail, setQMail] = useState("");
  const [qDisk, setQDisk] = useState("");
  const [qCpu, setQCpu] = useState("");
  const [qMem, setQMem] = useState("");
  const [savingQuotas, setSavingQuotas] = useState(false);

  // Package modal
  const [showPkgModal, setShowPkgModal] = useState(false);
  const [editingPkg, setEditingPkg] = useState<HostingPackage | null>(null);
  const [pkgName, setPkgName] = useState("");
  const [pkgDesc, setPkgDesc] = useState("");
  const [pkgSites, setPkgSites] = useState("");
  const [pkgDbs, setPkgDbs] = useState("");
  const [pkgMail, setPkgMail] = useState("");
  const [pkgDisk, setPkgDisk] = useState("");
  const [pkgCpu, setPkgCpu] = useState("");
  const [pkgMem, setPkgMem] = useState("");
  const [savingPkg, setSavingPkg] = useState(false);
  const [deletePkgTarget, setDeletePkgTarget] = useState<string | null>(null);

  // Users and packages load together: a user row shows its package name, and a
  // package row shows how many accounts use it.
  const loadUsers = async () => {
    try {
      const [data, pkgData] = await Promise.all([
        api.get<User[]>("/users"),
        api.get<HostingPackage[]>("/packages"),
      ]);
      setUsers(data);
      setPackages(pkgData);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load users");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadUsers();
  }, []);

  const handleCreate = async () => {
    setCreating(true);
    setMessage({ text: "", type: "" });
    try {
      await api.post("/users", { email, password, role, package_id: createPackageId || undefined });
      setShowCreate(false);
      setEmail("");
      setPassword("");
      setRole("user");
      setCreatePackageId("");
      setMessage({ text: "User created successfully", type: "success" });
      loadUsers();
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to create user",
        type: "error",
      });
    } finally {
      setCreating(false);
    }
  };

  const openQuotas = (user: User) => {
    setQuotaTarget(user);
    setQPkgId(user.package_id || "");
    setQSites(optStr(user.quota_max_sites));
    setQDbs(optStr(user.quota_max_databases));
    setQMail(optStr(user.quota_max_mailboxes));
    setQDisk(optStr(user.quota_max_disk_mb));
    setQCpu(optStr(user.quota_default_cpu_percent));
    setQMem(optStr(user.quota_default_memory_mb));
  };

  const handleSaveQuotas = async () => {
    if (!quotaTarget) return;
    setSavingQuotas(true);
    setMessage({ text: "", type: "" });
    try {
      await api.put(`/users/${quotaTarget.id}/quotas`, {
        package_id: qPkgId || null,
        quota_max_sites: parseOptInt(qSites),
        quota_max_databases: parseOptInt(qDbs),
        quota_max_mailboxes: parseOptInt(qMail),
        quota_max_disk_mb: parseOptInt(qDisk),
        quota_default_cpu_percent: parseOptInt(qCpu),
        quota_default_memory_mb: parseOptInt(qMem),
      });
      setQuotaTarget(null);
      setMessage({ text: "Account quotas updated", type: "success" });
      loadUsers();
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to update quotas",
        type: "error",
      });
    } finally {
      setSavingQuotas(false);
    }
  };

  const openPackageModal = (pkg?: HostingPackage) => {
    setEditingPkg(pkg || null);
    setPkgName(pkg?.name || "");
    setPkgDesc(pkg?.description || "");
    setPkgSites(optStr(pkg?.max_sites));
    setPkgDbs(optStr(pkg?.max_databases));
    setPkgMail(optStr(pkg?.max_mailboxes));
    setPkgDisk(optStr(pkg?.max_disk_mb));
    setPkgCpu(optStr(pkg?.default_cpu_percent));
    setPkgMem(optStr(pkg?.default_memory_mb));
    setShowPkgModal(true);
  };

  const handleSavePackage = async () => {
    setSavingPkg(true);
    setMessage({ text: "", type: "" });
    const payload = {
      name: pkgName,
      description: pkgDesc.trim(),
      max_sites: parseOptInt(pkgSites),
      max_databases: parseOptInt(pkgDbs),
      max_mailboxes: parseOptInt(pkgMail),
      max_disk_mb: parseOptInt(pkgDisk),
      default_cpu_percent: parseOptInt(pkgCpu),
      default_memory_mb: parseOptInt(pkgMem),
    };
    try {
      if (editingPkg) {
        await api.put(`/packages/${editingPkg.id}`, payload);
        setMessage({ text: `Package "${pkgName}" updated`, type: "success" });
      } else {
        await api.post("/packages", payload);
        setMessage({ text: `Package "${pkgName}" created`, type: "success" });
      }
      setShowPkgModal(false);
      loadUsers();
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to save package",
        type: "error",
      });
    } finally {
      setSavingPkg(false);
    }
  };

  const handleDeletePackage = async (pkg: HostingPackage) => {
    try {
      await api.delete(`/packages/${pkg.id}`);
      setDeletePkgTarget(null);
      setMessage({ text: `Package "${pkg.name}" deleted`, type: "success" });
      loadUsers();
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to delete package",
        type: "error",
      });
    }
  };

  const handleUpdateRole = async (id: string, newRole: string) => {
    try {
      await api.put(`/users/${id}`, { role: newRole });
      setEditTarget(null);
      setMessage({ text: "Role updated", type: "success" });
      loadUsers();
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to update",
        type: "error",
      });
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.delete(`/users/${id}`);
      setDeleteTarget(null);
      setMessage({ text: "User deleted", type: "success" });
      loadUsers();
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to delete",
        type: "error",
      });
    }
  };

  const handleToggleSuspend = async (user: User) => {
    setSuspendingId(user.id);
    setMessage({ text: "", type: "" });
    try {
      const data = await api.post<{ suspended: boolean; email: string }>(`/users/${user.id}/toggle-suspend`);
      setMessage({
        text: data.suspended ? `${user.email} has been suspended` : `${user.email} has been unsuspended`,
        type: "success",
      });
      loadUsers();
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to update user",
        type: "error",
      });
    } finally {
      setSuspendingId(null);
    }
  };

  const handleResetPassword = async (id: string) => {
    if (resetPwValue.length < 8) {
      setMessage({ text: "Password must be at least 8 characters", type: "error" });
      return;
    }
    setResettingPw(true);
    setMessage({ text: "", type: "" });
    try {
      await api.post(`/users/${id}/reset-password`, { password: resetPwValue });
      setResetPwTarget(null);
      setResetPwValue("");
      setMessage({ text: "Password reset successfully", type: "success" });
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to reset password",
        type: "error",
      });
    } finally {
      setResettingPw(false);
    }
  };

  // The door of last resort for an account whose authenticator is gone. Offered
  // only on rows that actually have an enrolment (`totp_enabled`), and never on
  // your own row — the API refuses that too, because resetting your own 2FA from
  // here would turn the factor off with no code presented at all.
  const handleReset2fa = async (id: string) => {
    setResetting2fa(true);
    setMessage({ text: "", type: "" });
    try {
      const data = await api.post<{ email: string }>(`/users/${id}/reset-2fa`);
      setReset2faTarget(null);
      setMessage({ text: `2FA reset for ${data.email}. They can sign in with their password and enrol again.`, type: "success" });
      loadUsers();
    } catch (e) {
      setMessage({
        text: e instanceof Error ? e.message : "Failed to reset 2FA",
        type: "error",
      });
    } finally {
      setResetting2fa(false);
    }
  };

  const isSelf = (id: string) => authUser?.id === id;

  if (error) {
    return (
      <div>
        <div className="bg-danger-500/10 text-danger-400 px-4 py-3 rounded-lg border border-danger-500/20">
          {error}
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-header-title">Users</h1>
          <p className="page-header-subtitle">Manage accounts and hosting packages</p>
        </div>
        <div className="flex items-center gap-2">
          {tab === "users" && users.length >= 2 && (
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search users..."
              className="px-3 py-1.5 bg-dark-800 border border-dark-600 rounded-lg text-sm text-dark-100 placeholder-dark-400 focus:outline-none focus:border-dark-400"
            />
          )}
          <button
            onClick={() => (tab === "users" ? setShowCreate(true) : openPackageModal())}
            className="px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 transition-colors flex items-center gap-2"
          >
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M12 4.5v15m7.5-7.5h-15" />
            </svg>
            {tab === "users" ? "Add User" : "New Package"}
          </button>
        </div>
      </div>

      <div className="p-6 lg:p-8">

      <div className="flex items-center gap-2 mb-5 border-b border-dark-600">
        {([["users", `Users (${users.length})`], ["packages", `Hosting Packages (${packages.length})`]] as const).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
              tab === key
                ? "border-rust-500 text-dark-50"
                : "border-transparent text-dark-300 hover:text-dark-100"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {message.text && (
        <div
          className={`mb-4 px-4 py-3 rounded-lg text-sm border ${
            message.type === "success"
              ? "bg-rust-500/10 text-rust-400 border-rust-500/20"
              : "bg-danger-500/10 text-danger-400 border-danger-500/20"
          }`}
        >
          {message.text}
        </div>
      )}

      {tab === "users" && (
      <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-x-auto">
        {loading ? (
          <div className="p-6 space-y-3 animate-pulse">
            {[...Array(4)].map((_, i) => (
              <div key={i} className="h-12 bg-dark-700 rounded w-full" />
            ))}
          </div>
        ) : !showCreate && users.length === 0 ? (
          <div className="p-12 text-center">
            <p className="text-dark-200 font-medium">No users</p>
          </div>
        ) : (
          <>
          {/* Desktop Table */}
          <table className="w-full hidden sm:table">
            <thead>
              <tr className="bg-dark-900 border-b border-dark-500">
                <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3">Email</th>
                <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3 w-28">Role</th>
                <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3 w-56">Resources / Plan</th>
                <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3 w-36">Created</th>
                <th scope="col" className="text-right text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3 w-44">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-dark-600">
              {users.filter((u) => u.email.toLowerCase().includes(search.toLowerCase())).map((user) => (
                <tr key={user.id} className={`table-row-hover ${user.role === "suspended" ? "opacity-60" : ""}`}>
                  <td className="px-5 py-4">
                    <div className="flex items-center gap-3">
                      <div className={`w-8 h-8 rounded-full flex items-center justify-center text-sm font-medium ${user.role === "suspended" ? "bg-dark-600 text-dark-400" : "bg-rust-500/15 text-rust-500"}`}>{user.email[0].toUpperCase()}</div>
                      <div className="flex items-center gap-2">
                        <span className="text-sm text-dark-50 font-mono">{user.email}</span>
                        {user.role === "suspended" && (
                          <span className="inline-flex px-2 py-0.5 rounded-full text-xs font-medium bg-danger-500/15 text-danger-400">Suspended</span>
                        )}
                      </div>
                    </div>
                  </td>
                  <td className="px-5 py-4">
                    {/* `reseller` is deliberately not editable here. This control
                        writes `users.role` and nothing else — `users.rs` has no
                        reference to `reseller_profiles` — so choosing it minted an
                        account that got the Reseller nav group and whose own panel
                        answered 404, and choosing away from it left an orphan
                        profile behind. Both directions belong to the Resellers
                        screen, which owns the profile as well as the role. */}
                    {user.role === "suspended" ? (
                      <span className="inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium bg-danger-500/15 text-danger-400">suspended</span>
                    ) : user.role === "reseller" ? (
                      <Link to="/resellers" title="Manage this reseller's quotas, branding and servers" className="inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium bg-rust-500/15 text-rust-400 hover:bg-rust-500/25 transition-colors">reseller</Link>
                    ) : editTarget === user.id ? (
                      <select value={editRole} onChange={(e) => setEditRole(e.target.value)} onBlur={() => { if (editRole !== user.role) handleUpdateRole(user.id, editRole); else setEditTarget(null); }} autoFocus className="text-sm border border-dark-500 rounded px-2 py-1">
                        <option value="admin">admin</option>
                        <option value="user">user</option>
                        <option value="client">client</option>
                      </select>
                    ) : (
                      <button onClick={() => { setEditTarget(user.id); setEditRole(user.role); }} className={`inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium cursor-pointer ${user.role === "admin" ? "bg-accent-600/15 text-accent-400" : "bg-accent-500/15 text-accent-400"}`}>{user.role}</button>
                    )}
                  </td>
                  <td className="px-5 py-4 text-xs text-dark-200">
                    <div className="font-mono">{user.site_count} sites &middot; {user.database_count} DB &middot; {user.mailbox_count} mail</div>
                    <div className="text-[11px] text-dark-400 mt-0.5">
                      {user.package_name ? (
                        <span className="text-rust-400">{user.package_name}</span>
                      ) : user.role === "admin" ? (
                        "Unlimited (admin)"
                      ) : (
                        "No package"
                      )}
                    </div>
                  </td>
                  <td className="px-5 py-4 text-sm text-dark-200 font-mono">{new Date(user.created_at).toLocaleDateString()}</td>
                  <td className="px-5 py-4 text-right">
                    {deleteTarget === user.id ? (
                      <div className="flex items-center justify-end gap-1">
                        <button onClick={() => handleDelete(user.id)} className="px-2 py-1 bg-danger-500 text-white rounded text-xs">Confirm</button>
                        <button onClick={() => setDeleteTarget(null)} className="px-2 py-1 bg-dark-600 text-dark-200 rounded text-xs">Cancel</button>
                      </div>
                    ) : (
                      <div className="flex items-center justify-end gap-1">
                        {user.role !== "admin" && (
                          <button
                            onClick={() => openQuotas(user)}
                            className="px-2 py-1 text-xs text-dark-300 hover:text-dark-50 bg-dark-700 rounded hover:bg-dark-600 transition-colors"
                            title="Assign package or quota limits"
                          >
                            Quotas
                          </button>
                        )}
                        {!isSelf(user.id) && (
                          <>
                            <button
                              onClick={() => handleToggleSuspend(user)}
                              disabled={suspendingId === user.id}
                              className={`px-2 py-1 text-xs rounded transition-colors disabled:opacity-50 flex items-center gap-1 ${
                                user.role === "suspended"
                                  ? "text-rust-400 bg-rust-500/10 hover:bg-rust-500/20"
                                  : "text-warn-400 bg-warn-500/10 hover:bg-warn-500/20"
                              }`}
                              title={user.role === "suspended" ? "Unsuspend user" : "Suspend user"}
                            >
                              {suspendingId === user.id && <span className="w-3 h-3 border-2 border-current/30 border-t-current rounded-full animate-spin" />}
                              {user.role === "suspended" ? "Unsuspend" : "Suspend"}
                            </button>
                            <button
                              onClick={() => { setResetPwTarget(user.id); setResetPwValue(""); }}
                              className="px-2 py-1 text-xs text-dark-300 hover:text-dark-50 bg-dark-700 rounded hover:bg-dark-600 transition-colors"
                              title="Reset password"
                            >
                              Reset PW
                            </button>
                          </>
                        )}
                        <button onClick={() => setDeleteTarget(user.id)} className="text-dark-300 hover:text-danger-500 transition-colors" title="Delete user">
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 00-7.5 0" /></svg>
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {/* Mobile Cards */}
          <div className="sm:hidden divide-y divide-dark-600">
            {users.filter((u) => u.email.toLowerCase().includes(search.toLowerCase())).map((user) => (
              <div key={user.id} className={`px-4 py-3 ${user.role === "suspended" ? "opacity-60" : ""}`}>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className={`w-8 h-8 rounded-full flex items-center justify-center text-sm font-medium shrink-0 ${user.role === "suspended" ? "bg-dark-600 text-dark-400" : "bg-rust-500/15 text-rust-500"}`}>{user.email[0].toUpperCase()}</div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-sm text-dark-50 font-mono block truncate">{user.email}</span>
                        {user.role === "suspended" && (
                          <span className="inline-flex px-1.5 py-0.5 rounded-full text-[10px] font-medium bg-danger-500/15 text-danger-400 shrink-0">Suspended</span>
                        )}
                      </div>
                      <span className="text-xs text-dark-300 font-mono">{new Date(user.created_at).toLocaleDateString()}</span>
                      <div className="text-[11px] text-dark-400 font-mono">
                        {user.site_count} sites &middot; {user.database_count} DB &middot; {user.mailbox_count} mail{user.package_name ? ` · ${user.package_name}` : ""}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0 ml-2">
                    <button onClick={() => { setEditTarget(user.id); setEditRole(user.role); }} className={`inline-flex px-2 py-0.5 rounded-full text-xs font-medium ${user.role === "admin" ? "bg-accent-600/15 text-accent-400" : user.role === "suspended" ? "bg-danger-500/15 text-danger-400" : "bg-accent-500/15 text-accent-400"}`}>{user.role}</button>
                    {!isSelf(user.id) && (
                      <button
                        onClick={() => handleToggleSuspend(user)}
                        disabled={suspendingId === user.id}
                        className={`px-2 py-1 text-xs rounded transition-colors disabled:opacity-50 ${
                          user.role === "suspended"
                            ? "text-rust-400 bg-rust-500/10"
                            : "text-warn-400 bg-warn-500/10"
                        }`}
                      >
                        {user.role === "suspended" ? "Unsuspend" : "Suspend"}
                      </button>
                    )}
                    {user.role !== "admin" && (
                      <button
                        onClick={() => openQuotas(user)}
                        className="px-2 py-1 text-xs text-dark-300 hover:text-dark-50 bg-dark-700 rounded hover:bg-dark-600 transition-colors"
                      >
                        Quotas
                      </button>
                    )}
                    {!isSelf(user.id) && (
                      <button
                        onClick={() => { setResetPwTarget(user.id); setResetPwValue(""); }}
                        className="p-1.5 text-dark-300 hover:text-dark-50"
                        title="Reset password"
                      >
                        <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="M15.75 5.25a3 3 0 0 1 3 3m3 0a6 6 0 0 1-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1 1 21.75 8.25Z" /></svg>
                      </button>
                    )}
                    {!isSelf(user.id) && user.totp_enabled && (
                      <button
                        onClick={() => setReset2faTarget(user.id)}
                        className="p-1.5 text-dark-300 hover:text-dark-50"
                        title="Reset two-factor authentication"
                      >
                        <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75 11.25 15 15 9.75m-3-7.036A11.959 11.959 0 0 1 3.598 6 11.99 11.99 0 0 0 3 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285Z" /></svg>
                      </button>
                    )}
                    {deleteTarget === user.id ? (
                      <div className="flex items-center gap-1">
                        <button onClick={() => handleDelete(user.id)} className="px-2 py-1 bg-danger-500 text-white rounded text-xs">Del</button>
                        <button onClick={() => setDeleteTarget(null)} className="px-2 py-1 bg-dark-600 text-dark-200 rounded text-xs">No</button>
                      </div>
                    ) : (
                      <button onClick={() => setDeleteTarget(user.id)} className="p-1.5 text-dark-300 hover:text-danger-500">
                        <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}><path strokeLinecap="round" strokeLinejoin="round" d="m14.74 9-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" /></svg>
                      </button>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
          </>
        )}
      </div>
      )}

      {tab === "packages" && (
      <div className="bg-dark-800 rounded-lg border border-dark-500 overflow-x-auto">
        {loading ? (
          <div className="p-6 space-y-3 animate-pulse">
            {[...Array(3)].map((_, i) => (
              <div key={i} className="h-12 bg-dark-700 rounded w-full" />
            ))}
          </div>
        ) : packages.length === 0 ? (
          <div className="p-12 text-center">
            <p className="text-dark-200 font-medium mb-1">No hosting packages yet</p>
            <p className="text-xs text-dark-400">Create reusable plans (sites, databases, mailboxes, disk, CPU/RAM defaults) to assign to accounts.</p>
          </div>
        ) : (
          <table className="w-full">
            <thead>
              <tr className="bg-dark-900 border-b border-dark-500">
                <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3">Package</th>
                <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3">Limits</th>
                <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3">Defaults</th>
                <th scope="col" className="text-left text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3 w-24">Accounts</th>
                <th scope="col" className="text-right text-xs font-medium text-dark-200 uppercase font-mono tracking-widest px-5 py-3 w-44">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-dark-600">
              {packages.map((pkg) => (
                <tr key={pkg.id} className="table-row-hover">
                  <td className="px-5 py-4">
                    <div className="text-sm font-medium text-dark-50">{pkg.name}</div>
                    {pkg.description && <div className="text-xs text-dark-400">{pkg.description}</div>}
                  </td>
                  <td className="px-5 py-4 text-xs font-mono text-dark-200">
                    Sites: {pkg.max_sites ?? "∞"} &middot; DBs: {pkg.max_databases ?? "∞"} &middot; Mail: {pkg.max_mailboxes ?? "∞"} &middot; Disk: {pkg.max_disk_mb != null ? `${pkg.max_disk_mb} MB` : "∞"}
                  </td>
                  <td className="px-5 py-4 text-xs font-mono text-dark-200">
                    CPU: {pkg.default_cpu_percent != null ? `${pkg.default_cpu_percent}%` : "—"} &middot; RAM: {pkg.default_memory_mb != null ? `${pkg.default_memory_mb} MB` : "—"}
                  </td>
                  <td className="px-5 py-4 text-sm text-dark-200">{pkg.user_count}</td>
                  <td className="px-5 py-4 text-right">
                    {deletePkgTarget === pkg.id ? (
                      <div className="flex items-center justify-end gap-1">
                        <button onClick={() => handleDeletePackage(pkg)} className="px-2 py-1 bg-danger-500 text-white rounded text-xs">Confirm</button>
                        <button onClick={() => setDeletePkgTarget(null)} className="px-2 py-1 bg-dark-600 text-dark-200 rounded text-xs">Cancel</button>
                      </div>
                    ) : (
                      <div className="flex items-center justify-end gap-1">
                        <button onClick={() => openPackageModal(pkg)} className="px-2 py-1 text-xs text-dark-300 hover:text-dark-50 bg-dark-700 rounded hover:bg-dark-600 transition-colors">Edit</button>
                        <button onClick={() => setDeletePkgTarget(pkg.id)} className="px-2 py-1 text-xs text-danger-400 bg-danger-500/10 rounded hover:bg-danger-500/20 transition-colors">Delete</button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      )}
      </div>

      {/* Create dialog */}
      {showCreate && (
        <div
          className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay"
          role="dialog"
          aria-labelledby="create-user-title"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              setShowCreate(false);
              setEmail("");
              setPassword("");
              setCreatePackageId("");
            }
          }}
        >
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[420px] dp-modal">
            <h3 id="create-user-title" className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">
              Create User
            </h3>
            <div className="space-y-4">
              <div>
                <label htmlFor="create-user-email" className="block text-sm font-medium text-dark-100 mb-1">
                  Email
                </label>
                <input
                  id="create-user-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500"
                  placeholder="user@example.com"
                  autoFocus
                />
                <p className="text-xs text-dark-400 mt-1">User's email address for login</p>
              </div>
              <div>
                <label htmlFor="create-user-password" className="block text-sm font-medium text-dark-100 mb-1">
                  Password
                </label>
                <input
                  id="create-user-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500"
                  placeholder="Minimum 8 characters"
                />
              </div>
              <div>
                <label htmlFor="create-user-role" className="block text-sm font-medium text-dark-100 mb-1">
                  Role
                </label>
                <select
                  id="create-user-role"
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500"
                >
                  <option value="user">User</option>
                  <option value="client">Client</option>
                  <option value="admin">Admin</option>
                </select>
                <p className="text-xs text-dark-400 mt-1">Admin has full access. User has limited access. <strong>Client</strong> can manage only the sites transferred to it and cannot create new ones — transfer a site from its own page. To make someone a <strong>reseller</strong>, create the account here and promote it in <Link to="/resellers" className="text-rust-400 hover:underline">Resellers</Link> — a reseller needs quotas and a profile, not just a role.</p>
              </div>
              {role !== "admin" && packages.length > 0 && (
                <div>
                  <label htmlFor="create-user-package" className="block text-sm font-medium text-dark-100 mb-1">
                    Hosting Package (optional)
                  </label>
                  <select
                    id="create-user-package"
                    value={createPackageId}
                    onChange={(e) => setCreatePackageId(e.target.value)}
                    className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500"
                  >
                    <option value="">None (unlimited)</option>
                    {packages.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                  </select>
                </div>
              )}
            </div>
            <div className="flex justify-end gap-2 mt-6">
              <button
                onClick={() => {
                  setShowCreate(false);
                  setEmail("");
                  setPassword("");
                  setCreatePackageId("");
                }}
                className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg hover:text-dark-100 hover:border-dark-400 transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={handleCreate}
                disabled={creating || !email || password.length < 8}
                className="flex items-center gap-2 px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50"
              >
                {creating && <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />}
                {creating ? "Creating..." : "Create User"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reset Password dialog */}
      {resetPwTarget && (
        <div
          className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay"
          role="dialog"
          aria-labelledby="reset-pw-title"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              setResetPwTarget(null);
              setResetPwValue("");
            }
          }}
        >
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[420px] dp-modal">
            <h3 id="reset-pw-title" className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">
              Reset Password
            </h3>
            <p className="text-sm text-dark-200 mb-4">
              Set a new password for <span className="font-mono text-dark-50">{users.find(u => u.id === resetPwTarget)?.email}</span>
            </p>
            <div>
              <label htmlFor="reset-pw-input" className="block text-sm font-medium text-dark-100 mb-1">
                New Password
              </label>
              <input
                id="reset-pw-input"
                type="password"
                value={resetPwValue}
                onChange={(e) => setResetPwValue(e.target.value)}
                className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500"
                placeholder="Minimum 8 characters"
                autoFocus
                onKeyDown={(e) => {
                  if (e.key === "Enter" && resetPwValue.length >= 8) {
                    handleResetPassword(resetPwTarget);
                  }
                }}
              />
            </div>
            <div className="flex justify-end gap-2 mt-6">
              <button
                onClick={() => {
                  setResetPwTarget(null);
                  setResetPwValue("");
                }}
                className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg hover:text-dark-100 hover:border-dark-400 transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={() => handleResetPassword(resetPwTarget)}
                disabled={resettingPw || resetPwValue.length < 8}
                className="flex items-center gap-2 px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50"
              >
                {resettingPw && <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />}
                {resettingPw ? "Resetting..." : "Reset Password"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Reset 2FA dialog */}
      {reset2faTarget && (
        <div
          className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay"
          role="dialog"
          aria-labelledby="reset-2fa-title"
          onKeyDown={(e) => {
            if (e.key === "Escape") setReset2faTarget(null);
          }}
        >
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[460px] dp-modal">
            <h3 id="reset-2fa-title" className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">
              Reset Two-Factor Authentication
            </h3>
            <p className="text-sm text-dark-200 mb-3">
              Turn off 2FA for <span className="font-mono text-dark-50">{users.find(u => u.id === reset2faTarget)?.email}</span>.
            </p>
            <p className="text-xs text-dark-300 mb-1">
              Their authenticator enrolment and any remaining recovery codes are erased, and every
              session they hold is signed out. They will be able to sign in with their password
              alone, and should enrol a new device straight away.
            </p>
            <p className="text-xs text-dark-300 mb-1">
              Any passkeys they have registered are <span className="text-dark-100">not</span> removed —
              a passkey is an independent factor and signs in on its own. This action repairs a
              locked-out account; it is not a way to lock someone out.
            </p>
            <p className="text-xs text-warn-400 mb-4">
              Do this only when you are satisfied the request came from the account holder — it
              removes their second factor.
            </p>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setReset2faTarget(null)}
                className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg hover:text-dark-100 hover:border-dark-400 transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={() => handleReset2fa(reset2faTarget)}
                disabled={resetting2fa}
                className="flex items-center gap-2 px-4 py-2 bg-danger-500 text-white rounded-lg text-sm font-medium hover:bg-danger-600 disabled:opacity-50"
              >
                {resetting2fa && <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />}
                {resetting2fa ? "Resetting..." : "Reset 2FA"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Quotas dialog */}
      {quotaTarget && (
        <div
          className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay"
          role="dialog"
          aria-labelledby="quotas-title"
          onKeyDown={(e) => {
            if (e.key === "Escape") setQuotaTarget(null);
          }}
        >
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[460px] dp-modal">
            <h3 id="quotas-title" className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">
              Account Quotas &mdash; {quotaTarget.email}
            </h3>
            <div className="space-y-3">
              <div>
                <label htmlFor="quota-package" className="block text-xs text-dark-300 mb-1">Hosting Package</label>
                <select id="quota-package" value={qPkgId} onChange={(e) => setQPkgId(e.target.value)} className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm">
                  <option value="">None</option>
                  {packages.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                </select>
              </div>
              <p className="text-[11px] text-dark-400">Leave fields blank to inherit from the hosting package (or unlimited if no package).</p>
              <div className="grid grid-cols-2 gap-3">
                <LimitField id="quota-sites" label="Max Sites" value={qSites} onChange={setQSites} placeholder="inherit / ∞" />
                <LimitField id="quota-dbs" label="Max Databases" value={qDbs} onChange={setQDbs} placeholder="inherit / ∞" />
                <LimitField id="quota-mail" label="Max Mailboxes" value={qMail} onChange={setQMail} placeholder="inherit / ∞" />
                <LimitField id="quota-disk" label="Max Disk (MB)" value={qDisk} onChange={setQDisk} placeholder="inherit / ∞" />
                <LimitField id="quota-cpu" label="Default CPU %" value={qCpu} onChange={setQCpu} placeholder="inherit" />
                <LimitField id="quota-mem" label="Default RAM (MB)" value={qMem} onChange={setQMem} placeholder="inherit" />
              </div>
            </div>
            <div className="flex justify-end gap-2 mt-6">
              <button
                onClick={() => setQuotaTarget(null)}
                className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg hover:text-dark-100 hover:border-dark-400 transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={handleSaveQuotas}
                disabled={savingQuotas}
                className="flex items-center gap-2 px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50"
              >
                {savingQuotas && <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />}
                {savingQuotas ? "Saving..." : "Save Quotas"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Package dialog */}
      {showPkgModal && (
        <div
          className="fixed inset-0 bg-black/30 flex items-center justify-center z-50 dp-modal-overlay"
          role="dialog"
          aria-labelledby="package-title"
          onKeyDown={(e) => {
            if (e.key === "Escape") setShowPkgModal(false);
          }}
        >
          <div className="bg-dark-800 rounded-lg shadow-xl p-6 w-[460px] dp-modal">
            <h3 id="package-title" className="text-xs font-medium text-dark-300 uppercase font-mono tracking-widest mb-4">
              {editingPkg ? "Edit Hosting Package" : "New Hosting Package"}
            </h3>
            <div className="space-y-3">
              <div>
                <label htmlFor="package-name" className="block text-xs text-dark-300 mb-1">Package Name</label>
                <input
                  id="package-name"
                  type="text"
                  value={pkgName}
                  onChange={(e) => setPkgName(e.target.value)}
                  placeholder="Starter / Business / Agency"
                  className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500"
                  autoFocus
                />
              </div>
              <div>
                <label htmlFor="package-description" className="block text-xs text-dark-300 mb-1">Description</label>
                <input
                  id="package-description"
                  type="text"
                  value={pkgDesc}
                  onChange={(e) => setPkgDesc(e.target.value)}
                  placeholder="Optional description"
                  className="w-full px-3 py-2 border border-dark-500 rounded-lg text-sm focus:ring-2 focus:ring-accent-500 focus:border-accent-500"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <LimitField id="package-sites" label="Max Sites" value={pkgSites} onChange={setPkgSites} placeholder="∞" />
                <LimitField id="package-dbs" label="Max Databases" value={pkgDbs} onChange={setPkgDbs} placeholder="∞" />
                <LimitField id="package-mail" label="Max Mailboxes" value={pkgMail} onChange={setPkgMail} placeholder="∞" />
                <LimitField id="package-disk" label="Max Disk (MB)" value={pkgDisk} onChange={setPkgDisk} placeholder="∞" />
                <LimitField id="package-cpu" label="Default CPU %" value={pkgCpu} onChange={setPkgCpu} placeholder="—" />
                <LimitField id="package-mem" label="Default RAM (MB)" value={pkgMem} onChange={setPkgMem} placeholder="—" />
              </div>
            </div>
            <div className="flex justify-end gap-2 mt-6">
              <button
                onClick={() => setShowPkgModal(false)}
                className="px-4 py-2 text-sm text-dark-300 border border-dark-600 rounded-lg hover:text-dark-100 hover:border-dark-400 transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={handleSavePackage}
                disabled={savingPkg || !pkgName.trim()}
                className="flex items-center gap-2 px-4 py-2 bg-rust-500 text-white rounded-lg text-sm font-medium hover:bg-rust-600 disabled:opacity-50"
              >
                {savingPkg && <span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />}
                {savingPkg ? "Saving..." : "Save Package"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
