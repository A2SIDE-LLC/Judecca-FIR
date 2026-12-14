const vscode = require('vscode');
const cp = require('child_process');

const LANG_IDS = new Set(['judecca-jds', 'judecca-jai', 'judecca-jud', 'judecca-j9']);

function getBin() {
  return vscode.workspace.getConfiguration('judecca').get('binaryPath', 'judecca');
}

function runCheck(doc, collection) {
  if (!LANG_IDS.has(doc.languageId) || doc.uri.scheme !== 'file') return;
  cp.execFile(getBin(), ['check', doc.uri.fsPath, '--json'], { timeout: 5000 }, (err, stdout) => {
    if (!stdout || !stdout.trim()) return;
    try {
      const res = JSON.parse(stdout.trim());
      if (res.ok) {
        collection.set(doc.uri, []);
      } else {
        const line = Math.max(0, (res.line || 1) - 1);
        const col = Math.max(0, (res.col || 1) - 1);
        const range = new vscode.Range(line, col, line, col + 10);
        const diag = new vscode.Diagnostic(range, `[${res.code}] ${res.message}`, vscode.DiagnosticSeverity.Error);
        diag.source = 'judecca';
        collection.set(doc.uri, [diag]);
      }
    } catch (_) {
      // ignore non-JSON stderr
    }
  });
}

function transpileCurrent(targetTier) {
  const editor = vscode.window.activeTextEditor;
  if (!editor) return;
  const fsPath = editor.document.uri.fsPath;
  cp.execFile(getBin(), ['transpile', fsPath, '--to', targetTier], { timeout: 10000 }, async (err, stdout, stderr) => {
    if (err) {
      vscode.window.showErrorMessage(`JUDECCA transpile failed: ${stderr || err.message}`);
      return;
    }
    const langMap = { jds: 'judecca-jds', jai: 'judecca-jai', jud: 'judecca-jud', j9: 'judecca-j9', 'j9-stealth': 'judecca-j9' };
    const doc = await vscode.workspace.openTextDocument({
      content: stdout,
      language: langMap[targetTier] || 'plaintext',
    });
    await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside);
  });
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('judecca');
  context.subscriptions.push(diagnostics);

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => runCheck(doc, diagnostics)),
    vscode.workspace.onDidSaveTextDocument((doc) => runCheck(doc, diagnostics)),
    vscode.commands.registerCommand('judecca.revealStealth', () => transpileCurrent('jds')),
    vscode.commands.registerCommand('judecca.transpileTo', async () => {
      const pick = await vscode.window.showQuickPick(
        ['jds', 'jai', 'jud', 'j9', 'j9-stealth'],
        { placeHolder: 'Select target JUDECCA 5-Tier syntax' }
      );
      if (pick) transpileCurrent(pick);
    })
  );

  if (vscode.window.activeTextEditor) {
    runCheck(vscode.window.activeTextEditor.document, diagnostics);
  }
}

function deactivate() {}

module.exports = { activate, deactivate };
