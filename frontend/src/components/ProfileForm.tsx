import { useState, type FormEvent } from "react";
import { Shell } from "../services/bindings/github.com/iammarco11/Wormhole/desktop";
import { type DeviceProfile } from "../services/bindings/github.com/iammarco11/Wormhole/core/types";

const inputClass =
  "w-full rounded-sm border border-white/25 bg-black px-3 py-2 text-sm placeholder:text-muted focus-visible:outline-2 focus-visible:outline-warning disabled:opacity-60";

type ProfileFormProps = {
  initialProfile: DeviceProfile;
  endpointLabel?: string;
  onSaved: (profile: DeviceProfile) => void;
};

export function ProfileForm({ initialProfile, endpointLabel = "Endpoint (optional)", onSaved }: ProfileFormProps) {
  const [profile, setProfile] = useState(initialProfile);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; error: boolean }>();

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setFeedback(undefined);

    try {
      const saved = await Shell.SaveProfile(profile);
      setProfile(saved);
      onSaved(saved);
      setFeedback({ text: "Profile saved", error: false });
    } catch (error) {
      setFeedback({
        text: error instanceof Error ? error.message : "Could not save the local profile.",
        error: true,
      });
    } finally {
      setSaving(false);
    }
  }

  return (
    <form className="mb-4 border-t border-white/25 pt-3" aria-labelledby="profile-heading" onSubmit={save}>
      <h2 id="profile-heading" className="mb-2 text-sm">Local profile</h2>
      <fieldset className="grid gap-3 sm:grid-cols-2" disabled={saving}>
        <label className="grid gap-1 text-xs text-muted">
          Device name
          <input
            className={inputClass + " text-white"}
            name="name"
            value={profile.name}
            onChange={(event) => {
              setProfile({ ...profile, name: event.currentTarget.value });
              setFeedback(undefined);
            }}
            required
          />
        </label>
        <label className="grid gap-1 text-xs text-muted">
          {endpointLabel}
          <input
            className={inputClass + " text-white"}
            name="endpoint"
            value={profile.endpoint}
            placeholder="203.0.113.10:51820"
            onChange={(event) => {
              setProfile({ ...profile, endpoint: event.currentTarget.value });
              setFeedback(undefined);
            }}
          />
        </label>
      </fieldset>
      <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">
        <button
          type="submit"
          className="rounded-sm bg-white px-3 py-2 text-xs text-black hover:bg-muted focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-warning disabled:opacity-60"
          disabled={saving}
        >
          Save profile
        </button>
        <p className={feedback?.error ? "text-xs text-warning" : "text-xs text-muted"} role="status">
          {feedback?.text}
        </p>
      </div>
    </form>
  );
}
