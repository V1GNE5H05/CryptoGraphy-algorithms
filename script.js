const affineCard = document.getElementById('affineCard');
const vigenereCard = document.getElementById('vigenereCard');
const playfairCard = document.getElementById('playfairCard');
const plainTextInput = document.getElementById('plainText');
const modeSelect = document.getElementById('modeSelect');
const keyTextInput = document.getElementById('keyText');
const keyTextInput2 = document.getElementById('keyText2');
const encryptBtn = document.getElementById('encryptBtn');
const cipherOutputWrap = document.getElementById('cipherOutputWrap');
const cipherTextArea = document.getElementById('cipherText');

let selectedCipher = 'affine';

function mod(n, m) {
    return ((n % m) + m) % m;
}

function gcd(a, b) {
    a = Math.abs(a);
    b = Math.abs(b);
    while (b !== 0) {
        const t = a % b;
        a = b;
        b = t;
    }
    return a;
}

function modInverse(a, m) {
    a = mod(a, m);
    for (let i = 1; i < m; i++) {
        if (mod(a * i, m) === 1) return i;
    }
    return -1;
}

function affineEncrypt(text, a, b) {
    if (gcd(a, 26) !== 1) {
        throw new Error("Key 'a' must be coprime with 26");
    }

    let out = '';
    for (let i = 0; i < text.length; i++) {
        let ch = text[i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = String.fromCharCode(ch.charCodeAt(0) - 65 + 97);
        }
        if (ch >= 'a' && ch <= 'z') {
            const x = ch.charCodeAt(0) - 97;
            const s = mod((a * x) + b, 26);
            out += String.fromCharCode(s + 97);
        } else {
            out += text[i];
        }
    }
    return out;
}

function affineDecrypt(text, a, b) {
    if (gcd(a, 26) !== 1) {
        throw new Error("Key 'a' must be coprime with 26");
    }
    const inv = modInverse(a, 26);
    if (inv === -1) {
        throw new Error("No modular inverse for key 'a' under mod 26");
    }

    let out = '';
    for (let i = 0; i < text.length; i++) {
        let ch = text[i];
        if (ch >= 'A' && ch <= 'Z') {
            ch = String.fromCharCode(ch.charCodeAt(0) - 65 + 97);
        }
        if (ch >= 'a' && ch <= 'z') {
            const y = ch.charCodeAt(0) - 97;
            const s = mod(inv * (y - b), 26);
            out += String.fromCharCode(s + 97);
        } else {
            out += text[i];
        }
    }
    return out;
}

function normalizeVigenereKey(key) {
    const cleaned = (key || '').toLowerCase().replace(/[^a-z]/g, '');
    if (!cleaned) {
        throw new Error('Key must contain at least one letter (a-z).');
    }
    return cleaned;
}

function vigenereEncrypt(text, key) {
    const k = normalizeVigenereKey(key);
    let out = '';
    let j = 0;

    for (let i = 0; i < text.length; i++) {
        let ch = text[i];
        const original = ch;

        if (ch >= 'A' && ch <= 'Z') {
            ch = String.fromCharCode(ch.charCodeAt(0) - 65 + 97);
        }

        if (ch >= 'a' && ch <= 'z') {
            const x = ch.charCodeAt(0) - 97;
            const shift = k.charCodeAt(j % k.length) - 97;
            const s = mod(x + shift, 26);
            out += String.fromCharCode(s + 97);
            j++;
        } else {
            out += original;
        }
    }
    return out;
}

function vigenereDecrypt(text, key) {
    const k = normalizeVigenereKey(key);
    let out = '';
    let j = 0;

    for (let i = 0; i < text.length; i++) {
        let ch = text[i];
        const original = ch;

        if (ch >= 'A' && ch <= 'Z') {
            ch = String.fromCharCode(ch.charCodeAt(0) - 65 + 97);
        }

        if (ch >= 'a' && ch <= 'z') {
            const y = ch.charCodeAt(0) - 97;
            const shift = k.charCodeAt(j % k.length) - 97;
            const s = mod(y - shift, 26);
            out += String.fromCharCode(s + 97);
            j++;
        } else {
            out += original;
        }
    }
    return out;
}

function normalizeLettersOnly(text) {
    return (text || '').toLowerCase().replace(/[^a-z]/g, '').replace(/j/g, 'i');
}

function buildPlayfairSquare(key) {
    const cleaned = normalizeLettersOnly(key);
    if (!cleaned) {
        throw new Error('Key must contain at least one letter (a-z).');
    }

    const seen = new Set();
    const alphabet = 'abcdefghiklmnopqrstuvwxyz'; // no j
    const sequence = [];

    for (const ch of cleaned + alphabet) {
        if (!seen.has(ch)) {
            seen.add(ch);
            sequence.push(ch);
        }
    }

    const pos = new Map();
    for (let i = 0; i < 25; i++) {
        const r = Math.floor(i / 5);
        const c = i % 5;
        pos.set(sequence[i], { r, c });
    }

    return { square: sequence, pos };
}

function playfairPreparePlaintext(text) {
    const cleaned = normalizeLettersOnly(text);
    const pairs = [];
    let i = 0;

    while (i < cleaned.length) {
        const a = cleaned[i];
        const b = cleaned[i + 1];

        if (!b) {
            pairs.push([a, 'x']);
            break;
        }

        if (a === b) {
            pairs.push([a, 'x']);
            i += 1;
        } else {
            pairs.push([a, b]);
            i += 2;
        }
    }

    return pairs;
}

function playfairPrepareCiphertext(text) {
    const cleaned = normalizeLettersOnly(text);
    const pairs = [];
    for (let i = 0; i < cleaned.length; i += 2) {
        const a = cleaned[i];
        const b = cleaned[i + 1] || 'x';
        pairs.push([a, b]);
    }
    return pairs;
}

function playfairTransformPair(pair, squareInfo, direction) {
    const { square, pos } = squareInfo;
    const a = pair[0];
    const b = pair[1];
    const pa = pos.get(a);
    const pb = pos.get(b);
    if (!pa || !pb) {
        throw new Error('Invalid Playfair input');
    }

    // same row
    if (pa.r === pb.r) {
        const shift = direction === 'encrypt' ? 1 : -1;
        const a2 = square[pa.r * 5 + mod(pa.c + shift, 5)];
        const b2 = square[pb.r * 5 + mod(pb.c + shift, 5)];
        return a2 + b2;
    }

    // same column
    if (pa.c === pb.c) {
        const shift = direction === 'encrypt' ? 1 : -1;
        const a2 = square[mod(pa.r + shift, 5) * 5 + pa.c];
        const b2 = square[mod(pb.r + shift, 5) * 5 + pb.c];
        return a2 + b2;
    }

    // rectangle
    const a2 = square[pa.r * 5 + pb.c];
    const b2 = square[pb.r * 5 + pa.c];
    return a2 + b2;
}

function playfairEncrypt(text, key) {
    const squareInfo = buildPlayfairSquare(key);
    const pairs = playfairPreparePlaintext(text);
    let out = '';
    for (const pair of pairs) {
        out += playfairTransformPair(pair, squareInfo, 'encrypt');
    }
    return out;
}

function playfairDecrypt(text, key) {
    const squareInfo = buildPlayfairSquare(key);
    const pairs = playfairPrepareCiphertext(text);
    let out = '';
    for (const pair of pairs) {
        out += playfairTransformPair(pair, squareInfo, 'decrypt');
    }
    return out;
}

function applyModeUI() {
    const mode = modeSelect.value;
    const isEncrypt = mode === 'encrypt';

    plainTextInput.placeholder = isEncrypt ? 'Plain text' : 'Cipher text';
    encryptBtn.textContent = isEncrypt ? 'Encrypt' : 'Decrypt';
    cipherTextArea.placeholder = isEncrypt ? 'Cipher text' : 'Plain text';
}

function applyCipherUI() {
    const isAffine = selectedCipher === 'affine';
    const isVigenere = selectedCipher === 'vigenere';
    const isPlayfair = selectedCipher === 'playfair';

    affineCard.classList.toggle('is-active', isAffine);
    vigenereCard.classList.toggle('is-active', isVigenere);
    playfairCard.classList.toggle('is-active', isPlayfair);

    if (isAffine) {
        keyTextInput.placeholder = 'Key a';
        keyTextInput2.placeholder = 'Key b';
        keyTextInput2.disabled = plainTextInput.disabled;
    } else {
        keyTextInput.placeholder = isPlayfair ? 'Key (word)' : 'Key';
        keyTextInput2.placeholder = 'Key b (not used)';
        keyTextInput2.value = '';
        keyTextInput2.disabled = true;
    }
}

function setEnabled(isEnabled) {
    plainTextInput.disabled = !isEnabled;
    modeSelect.disabled = !isEnabled;
    keyTextInput.disabled = !isEnabled;
    encryptBtn.disabled = !isEnabled;

    if (isEnabled) {
        applyModeUI();
        applyCipherUI();
        plainTextInput.focus();
    } else {
        affineCard.classList.remove('is-active');
        vigenereCard.classList.remove('is-active');
        playfairCard.classList.remove('is-active');
        keyTextInput2.disabled = true;
    }
}

function enableFromCardInteraction() {
    setEnabled(true);
}

function selectCipher(cipherName) {
    selectedCipher = cipherName;
    setEnabled(true);
    cipherOutputWrap.classList.add('is-hidden');
    cipherTextArea.value = '';
}

affineCard.addEventListener('click', () => selectCipher('affine'));
affineCard.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        selectCipher('affine');
    }
});

vigenereCard.addEventListener('click', () => selectCipher('vigenere'));
vigenereCard.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        selectCipher('vigenere');
    }
});

playfairCard.addEventListener('click', () => selectCipher('playfair'));
playfairCard.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        selectCipher('playfair');
    }
});

encryptBtn.addEventListener('click', () => {
    const inputText = plainTextInput.value || '';
    const mode = modeSelect.value;

    const isAffine = selectedCipher === 'affine';
    const isPlayfair = selectedCipher === 'playfair';

    encryptBtn.disabled = true;
    encryptBtn.textContent = mode === 'decrypt' ? 'Decrypting...' : 'Encrypting...';

    try {
        let output = '';
        if (isAffine) {
            const a = parseInt(keyTextInput.value, 10);
            const b = parseInt(keyTextInput2.value, 10);
            if (!Number.isFinite(a) || !Number.isFinite(b)) {
                throw new Error('Please enter numeric keys a and b.');
            }
            output = mode === 'decrypt' ? affineDecrypt(inputText, a, b) : affineEncrypt(inputText, a, b);
        } else if (isPlayfair) {
            const key = keyTextInput.value;
            output = mode === 'decrypt' ? playfairDecrypt(inputText, key) : playfairEncrypt(inputText, key);
        } else {
            const key = keyTextInput.value;
            output = mode === 'decrypt' ? vigenereDecrypt(inputText, key) : vigenereEncrypt(inputText, key);
        }
        cipherTextArea.value = output;
        cipherOutputWrap.classList.remove('is-hidden');
    } catch (e) {
        cipherTextArea.value = `Error: ${e.message || e}`;
        cipherOutputWrap.classList.remove('is-hidden');
    } finally {
        encryptBtn.disabled = false;
        applyModeUI();
    }
});

modeSelect.addEventListener('change', () => {
    applyModeUI();
    cipherOutputWrap.classList.add('is-hidden');
    cipherTextArea.value = '';
});

// Initial state
setEnabled(false);
cipherOutputWrap.classList.add('is-hidden');
