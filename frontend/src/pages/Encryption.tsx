import { useState } from 'react';
import { call, download, fileForm } from '../api';
import { Button, Copy, Field, FileDrop, PageHead, PasswordField, Problem, Tabs } from '../components/ui';
import { bytes } from '../format';
import { useAction } from '../hooks';

type Action = 'encrypt' | 'decrypt';

export function EncryptionPage() {
  const [action, setAction] = useState<Action>('encrypt');
  const [text, setText] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [result, setResult] = useState('');
  const [saved, setSaved] = useState('');
  const verb = action === 'encrypt' ? 'Encrypt' : 'Decrypt';

  const reset = () => {
    setResult('');
    setSaved('');
    onText.clear();
    onFile.clear();
  };
  const onText = useAction(async () => {
    setResult('');
    setResult((await call<{ text: string }>('POST', '/encryption/text', { action, text, passphrase })).text);
  });
  const onFile = useAction(async () => {
    setSaved('');
    setSaved(await download('POST', '/encryption/file', fileForm(file!, 'file', { action, passphrase })));
  });

  return (
    <>
      <PageHead title="Encryption">
        Lock text or a file with a passphrase, for example before you email it. Trident doesn't keep the passphrase or what you
        encrypt, so nobody can help you if you forget it.
      </PageHead>
      <Tabs
        label="What to do"
        value={action}
        onChange={(next) => {
          setAction(next);
          reset();
          setText('');
          setFile(null);
        }}
        options={[
          ['encrypt', 'Encrypt'],
          ['decrypt', 'Decrypt'],
        ]}
      />
      <div style={{ maxWidth: 520, marginInline: 0 }}>
        <PasswordField
          label="Passphrase"
          hint={action === 'encrypt' ? 'At least 12 characters. Send it another way than the message itself.' : 'The one that was used to encrypt it.'}
          value={passphrase}
          onValue={setPassphrase}
          autoComplete="off"
          maxLength={1024}
        />
      </div>
      <div className="split gap">
        <section className="stack">
          <h2>Text</h2>
          <Field label={action === 'encrypt' ? 'Text to encrypt' : 'Encrypted text'}>
            {(props) => (
              <textarea {...props} className={`input ${action === 'decrypt' ? 'mono' : ''}`} style={{ minHeight: 150 }} value={text} spellCheck={action === 'encrypt'} onChange={(event) => setText(event.target.value)} />
            )}
          </Field>
          <Problem>{onText.error}</Problem>
          <div>
            <Button primary busy={onText.busy} disabled={!text || !passphrase} onClick={() => void onText.run()}>
              {verb} text
            </Button>
          </div>
          <div aria-live="polite">
            {result && (
              <div className="stack">
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <h3>{action === 'encrypt' ? 'Encrypted text' : 'Original text'}</h3>
                  <Copy text={result} label="Copy text" />
                </div>
                <pre className="output" tabIndex={0} aria-label="Result">
                  {result}
                </pre>
              </div>
            )}
          </div>
        </section>
        <section className="stack">
          <h2>File</h2>
          <FileDrop
            title={file ? file.name : 'Choose a file'}
            hint={file ? bytes(file.size) : action === 'encrypt' ? 'Any kind of file' : 'A file that ends in .trident'}
            onFiles={([chosen]) => {
              setFile(chosen!);
              reset();
            }}
          />
          <Problem>{onFile.error}</Problem>
          <div>
            <Button primary busy={onFile.busy} disabled={!file || !passphrase} onClick={() => void onFile.run()}>
              {verb} file
            </Button>
          </div>
          <p role="status">{saved && `Saved as ${saved} in your downloads.`}</p>
        </section>
      </div>
      <section>
        <p className="muted">
          Uses Fernet: AES-128 encryption with an HMAC-SHA256 signature, so changes are noticed. The key comes from your passphrase
          through scrypt, which makes guessing slow.
        </p>
      </section>
    </>
  );
}
