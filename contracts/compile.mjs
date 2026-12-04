import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const solc = require('solc');

const EXPECTED_SOLC_FULL = '0.8.28+commit.7893614a.Emscripten.clang';
const actualVer = solc.version();
if (actualVer !== EXPECTED_SOLC_FULL) {
  console.error(`ERROR: solc version mismatch (got ${actualVer}, expected ${EXPECTED_SOLC_FULL})`);
  process.exit(1);
}

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const srcDir = path.resolve(scriptDir, 'src');
const prodOutDir = path.resolve(scriptDir, 'out');
const mocksOutDir = path.resolve(scriptDir, 'out', 'mocks');
fs.mkdirSync(prodOutDir, { recursive: true });

function compileBatch(label, files, targetOutDir, emitStandardJson) {
  fs.mkdirSync(targetOutDir, { recursive: true });
  const sources = {};
  for (const f of files) {
    sources[f] = { content: fs.readFileSync(path.join(srcDir, f), 'utf8') };
  }

  // `cancun` is unambiguously supported on Arbitrum One, Arbitrum Sepolia, and Ethereum L1
  // (EIP-7702 is protocol-level, not a compiler opcode); runs=10000 optimizes recurring rescue gas.
  const input = {
    language: 'Solidity',
    sources,
    settings: {
      evmVersion: 'cancun',
      optimizer: { enabled: true, runs: 10000 },
      outputSelection: {
        '*': {
          '*': ['abi', 'metadata', 'evm.bytecode.object', 'evm.deployedBytecode.object'],
        },
      },
    },
  };

  if (emitStandardJson) {
    fs.writeFileSync(
      path.join(targetOutDir, `${label}.standard-json.json`),
      JSON.stringify(input, null, 2),
    );
  }

  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  let hasError = false;
  if (output.errors) {
    for (const err of output.errors) {
      console.error(err.formattedMessage);
      if (err.severity === 'error') hasError = true;
    }
  }
  if (hasError) process.exit(1);

  for (const [, contracts] of Object.entries(output.contracts)) {
    for (const [contractName, artifact] of Object.entries(contracts)) {
      const bytecode = artifact.evm.bytecode.object;
      if (!bytecode) continue;
      const deployed = artifact.evm.deployedBytecode.object;
      const outPath = path.join(targetOutDir, `${contractName}.json`);
      fs.writeFileSync(
        outPath,
        JSON.stringify(
          {
            contractName,
            compilerVersion: actualVer,
            evmVersion: 'cancun',
            optimizerRuns: 10000,
            abi: artifact.abi,
            metadata: artifact.metadata,
            bytecode: '0x' + bytecode,
            deployedBytecode: '0x' + deployed,
          },
          null,
          2,
        ),
      );
      console.log(
        `Compiled [${label}] ${contractName} (init=${bytecode.length / 2} B, runtime=${deployed.length / 2} B) -> ${outPath}`,
      );
    }
  }
}

console.log(`Compiling with pinned solc ${actualVer}...`);
// 1. Isolated production build (zero test-fixture contamination + Arbiscan standard-JSON!)
compileBatch('prod', ['DropAngelDelegate.sol', 'SafeWrapper.sol'], prodOutDir, true);

// 2. Test / war-game mocks are opt-in (`node compile.mjs --mocks`) and write to `out/mocks/`
if (process.argv.includes('--mocks')) {
  compileBatch(
    'mocks',
    ['MockVAR.sol', 'MaliciousSweeper7702.sol', 'MockUSDC3009.sol', 'MockDistributor.sol'],
    mocksOutDir,
    false,
  );
}
