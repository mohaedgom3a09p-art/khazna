const COMMON = new Set([
  "password",
  "passwd",
  "123456",
  "12345678",
  "123456789",
  "qwerty",
  "azerty",
  "abc123",
  "iloveyou",
  "welcome",
  "admin",
  "letmein",
  "monkey",
  "dragon",
  "football",
  "master",
  "sunshine",
  "princess",
  "000000",
  "111111",
  "كلمةالسر",
  "كلمهالسر",
  "باسورد",
  "اسد",
]);

const SEQUENCES = ["0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"];

const ARABIC = /[\u0600-\u06FF]/;

export function characterClasses(password) {
  let classes = 0;
  if (/[a-z]/.test(password)) classes += 1;
  if (/[A-Z]/.test(password)) classes += 1;
  if (/[0-9]/.test(password)) classes += 1;
  if (ARABIC.test(password)) classes += 1;
  if (/[^a-zA-Z0-9\u0600-\u06FF]/.test(password)) classes += 1;
  return classes;
}

export function hasRun(password, minimum = 3) {
  let run = 1;
  for (let index = 1; index < password.length; index += 1) {
    if (password[index] === password[index - 1]) {
      run += 1;
      if (run >= minimum) return true;
    } else {
      run = 1;
    }
  }
  return false;
}

export function hasSequence(password, minimum = 4) {
  const lowered = password.toLowerCase();
  for (const sequence of SEQUENCES) {
    const reversed = [...sequence].reverse().join("");
    for (let start = 0; start + minimum <= sequence.length; start += 1) {
      const window = sequence.slice(start, start + minimum);
      if (lowered.includes(window) || lowered.includes([...window].reverse().join(""))) {
        return true;
      }
    }
    if (lowered.includes(reversed.slice(0, minimum))) return true;
  }
  return false;
}

export function estimate(password) {
  const value = String(password ?? "");
  const suggestions = [];
  if (!value) {
    return { score: 0, label: "فاضية", bits: 0, suggestions: ["اكتب كلمة سر."] };
  }

  const length = [...value].length;
  const classes = characterClasses(value);
  const common = COMMON.has(value.toLowerCase().replace(/\s+/g, ""));
  const run = hasRun(value);
  const sequence = hasSequence(value);

  let bits = length * Math.log2(Math.max(classes, 1) * 20 + 1);
  if (common) bits = Math.min(bits, 12);
  if (run) bits -= 10;
  if (sequence) bits -= 10;
  if (/^\d+$/.test(value)) bits -= 8;
  bits = Math.max(0, Math.round(bits));

  if (length < 8) suggestions.push("خلّيها 12 حرف على الأقل.");
  if (classes < 3) suggestions.push("اخلط حروف كبيرة وصغيرة وأرقام ورموز.");
  if (common) suggestions.push("دي كلمة سر مشهورة، أي حد هيجربها أول حاجة.");
  if (run) suggestions.push("في حرف متكرر كتير ورا بعض.");
  if (sequence) suggestions.push("في تسلسل زي 1234 أو abcd، ده سهل يتوقع.");

  let score = 0;
  if (bits >= 30) score = 1;
  if (bits >= 50) score = 2;
  if (bits >= 70) score = 3;
  if (bits >= 95) score = 4;
  if (common) score = Math.min(score, 1);

  const labels = ["ضعيفة جداً", "ضعيفة", "متوسطة", "قوية", "قوية جداً"];
  return { score, label: labels[score], bits, suggestions };
}

export function strengthColor(score) {
  return ["#fb7185", "#fb923c", "#fbbf24", "#4ade80", "#22c55e"][score] || "#fb7185";
}
