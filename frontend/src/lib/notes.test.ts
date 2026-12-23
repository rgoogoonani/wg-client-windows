import { describe, expect, it } from "vitest";
import { releaseNotes } from "./notes";

const notes = `## Green Ping Client برای ویندوز — بتا ۴

فایل \`Green-Ping-Client-1.0.0-beta.4-setup.exe\` را دانلود کنید.

### اتصال
- OpenVPN دیگر **گیر** نمی‌کند

اگر مشکلی بود، لاگ را بفرستید.

---

### English
Fourth beta.

- See [the page](https://example.com) and \`x\`.

SHA-256: \`abc\` (all hashes in \`SHA256SUMS.txt\`)

**Licenses:** OpenVPN and more.
`;

describe("releaseNotes", () => {
  it("shows the news in the user's language only", () => {
    expect(releaseNotes(notes, "fa")).toEqual([
      { kind: "heading", text: "اتصال" },
      { kind: "item", text: "\u2068OpenVPN\u2069 دیگر گیر نمی‌کند" },
      { kind: "text", text: "اگر مشکلی بود، لاگ را بفرستید." },
    ]);
    expect(releaseNotes(notes, "en")).toEqual([
      { kind: "text", text: "Fourth beta." },
      { kind: "item", text: "See the page and x." },
    ]);
  });

  it("keeps names in order", () => {
    expect(releaseNotes("- نام 7-Zip File Manager و ۲ یا 3 مورد", "fa")[0].text).toBe("نام \u20687-Zip File Manager\u2069 و ۲ یا 3 مورد");
  });

  it("shows notes that come in one language", () => {
    expect(releaseNotes("### New\r\n* faster", "fa")).toEqual([
      { kind: "heading", text: "New" },
      { kind: "item", text: "faster" },
    ]);
    expect(releaseNotes("", "fa")).toEqual([]);
  });
});
