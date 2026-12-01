package org.matrix.teesim

import java.io.ByteArrayInputStream
import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.Base64
import javax.xml.parsers.DocumentBuilderFactory
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.json.JSONArray
import org.json.JSONObject
import org.w3c.dom.Element

/**
 * Parses a keybox.xml for the WebUI's keybox inspector. For each `<Key algorithm>` block it decodes
 * the certificate chain and reports the fields that let a user spot a bad keybox — subject/issuer,
 * validity (with expiry), key type and size, and whether the chain links up — plus whether a
 * private key is present. Read-only: the private key material is never returned, only that it
 * exists.
 *
 * It also runs the checks that decide whether a keybox would pass Play Integrity / hardware
 * attestation: each cert's signature is verified against its parent, [RootPublicKey] classifies the
 * root the chain terminates in (Google, AOSP software, Knox, or unknown), and every serial is
 * looked up in Google's revocation list ([RevocationList]). A Google-rooted, cryptographically
 * linked, unrevoked chain is a genuine live keybox; a revoked or software-rooted one is not.
 */
object KeyboxInspector {

    private val NAME_RE = Regex("^[A-Za-z0-9._-]+\\.xml$")

    /**
     * Coerce to a safe *.xml basename inside the module dir, or null. Mirrors the WebUI's safeName.
     */
    private fun safeName(raw: String): String? {
        val name = raw.trim().substringAfterLast('/').substringAfterLast('\\')
        if (name.isEmpty() || name.contains("..") || !NAME_RE.matches(name)) return null
        return name
    }

    /**
     * The keybox a profile names: a plain name through [safeName], and a path with a subdirectory —
     * which only a hand-edited config.json has — kept as written, as long as it stays inside the
     * data directory and names an .xml file.
     */
    private fun profileKeybox(raw: String): File? {
        val rel = raw.trim()
        if (!rel.contains('/')) return safeName(rel)?.let { File(Const.DATA_DIR, it) }
        return try {
            val root = File(Const.DATA_DIR).canonicalFile
            val f = File(root, rel).canonicalFile
            f.takeIf { it.path.startsWith(root.path + File.separator) && it.name.endsWith(".xml") }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * What the keybox [file] states about the device it was provisioned for, or null when it states
     * nothing — a factory keybox carries no provisioningInfo, and a refused issuance carries a
     * verdict without the hash. Taken as a file rather than a name, since a profile may name one in
     * a subdirectory that [safeName] would flatten onto another. Read from disk on each call, which
     * is once per config push; the file is small and the parse is not on any hot path.
     */
    fun provisioningAt(file: File): KeyboxDetail.Provisioning? {
        val name = file.name
        if (!file.isFile) return null
        return try {
            val root = newSafeBuilder().parse(file).documentElement
            val scope = firstChild(root, "Keybox") ?: root
            val nodes = scope.getElementsByTagName("Certificate")
            val certs = ArrayList<X509Certificate>(nodes.length)
            for (i in 0 until nodes.length) parsePem(nodes.item(i).textContent)?.let {
                certs.add(it)
            }
            KeyboxDetail.provisioningOf(certs)
        } catch (e: Exception) {
            SystemLogger.warning("KeyboxInspector: could not read provisioning info from $name", e)
            null
        }
    }

    /**
     * What the keybox named [rawName] states, as the WebUI's profile editor needs it: the default
     * every field a profile leaves empty takes, and whether the keybox or this device is the one
     * saying it. The editor asks per keybox rather than per profile because it asks about a DRAFT —
     * the keybox a profile has just been pointed at, before any of it is saved or pushed.
     */
    fun states(rawName: String, harvest: Harvester.Record?): JSONObject {
        val file = profileKeybox(rawName) ?: return fail("invalid keybox name")
        val name = rawName.trim()
        if (!file.isFile) return fail("no such keybox: $name")
        if (harvest == null) return fail("no harvest yet")
        val stated = provisioningAt(file)
        val out = JSONObject().put("ok", true).put("name", name)
        stated?.fingerprint?.let { out.put("fingerprint", it) }
        val fields = JSONObject()
        for ((field, d) in ProfileDefaults.from(stated, harvest)) {
            fields.put(
                field,
                JSONObject()
                    .put("value", d.value)
                    .put("source", if (d.fromKeybox) "keybox" else "harvest"),
            )
        }
        out.put("defaults", fields)
        return out
    }

    fun inspect(rawName: String, forceRefresh: Boolean = false): JSONObject {
        val name = safeName(rawName) ?: return fail("invalid keybox name")
        val file = File(Const.DATA_DIR, name)
        if (!file.isFile) return fail("no such keybox: $name")
        // Pull-to-refresh on the detail page re-fetches Google's revocation list before
        // re-checking.
        if (forceRefresh) RevocationList.forceRefresh()
        return try {
            val doc = newSafeBuilder().parse(file)
            val root = doc.documentElement
            val kb = firstChild(root, "Keybox")
            val scope = kb ?: root
            val keyNodes = scope.getElementsByTagName("Key")
            val keys = JSONArray()
            for (i in 0 until keyNodes.length) {
                (keyNodes.item(i) as? Element)?.let { keys.put(inspectKey(it)) }
            }
            JSONObject()
                .put("ok", true)
                .put("name", name)
                .put("deviceId", kb?.getAttribute("DeviceID") ?: "")
                .put("revocationListAvailable", RevocationList.available())
                .put("keys", keys)
        } catch (e: Exception) {
            SystemLogger.warning("KeyboxInspector: failed to parse $name", e)
            fail("could not parse keybox: ${e.message}")
        }
    }

    /**
     * Canonical subject-DN -> keybox filename, across every `*.xml` keybox in the module dir. Used
     * to attribute a stored attestation key to the keybox that signed it: the key's leaf
     * certificate is issued by the keybox's signing (batch) cert, whose subject appears here, and
     * the batch/intermediate/ root certs of the key's chain are keybox subjects too — so a hit on
     * either the leaf's issuer or any chain subject names the signer. Best effort: an unparseable
     * keybox simply contributes nothing.
     */
    fun signerIndex(): Map<String, String> {
        val out = HashMap<String, String>()
        val files =
            File(Const.DATA_DIR).listFiles { f -> f.isFile && NAME_RE.matches(f.name) }
                ?: return out
        for (file in files) {
            try {
                val certNodes =
                    newSafeBuilder().parse(file).documentElement.getElementsByTagName("Certificate")
                for (i in 0 until certNodes.length) {
                    val cert = parsePem(certNodes.item(i).textContent) ?: continue
                    out[canonicalDn(cert.subjectX500Principal)] = file.name
                }
            } catch (e: Exception) {
                SystemLogger.warning("KeyboxInspector.signerIndex: skipping ${file.name}", e)
            }
        }
        return out
    }

    /**
     * Every keybox's signing chain as a set of its certificates' canonical subject DNs — one entry
     * per `<Key>` block (a keybox usually holds an ecdsa and an rsa chain), paired with the keybox
     * filename. Used to attribute a stored attestation key to a keybox only when the key's own
     * chain embeds that keybox's WHOLE chain, from the root certificate down through the
     * intermediate to the batch signer. A single shared root/intermediate — as a genuine device key
     * shares with a Google keybox — is not enough, so a coincidental match no longer names a
     * keybox. Best effort: an unparseable keybox or chain simply contributes nothing.
     */
    fun signerChains(): List<Pair<String, Set<String>>> {
        val out = ArrayList<Pair<String, Set<String>>>()
        val files =
            File(Const.DATA_DIR).listFiles { f -> f.isFile && NAME_RE.matches(f.name) }
                ?: return out
        for (file in files) {
            try {
                val root = newSafeBuilder().parse(file).documentElement
                val scope = firstChild(root, "Keybox") ?: root
                val keyNodes = scope.getElementsByTagName("Key")
                for (i in 0 until keyNodes.length) {
                    val ke = keyNodes.item(i) as? Element ?: continue
                    val certParent = firstChild(ke, "CertificateChain") ?: ke
                    val certNodes = certParent.getElementsByTagName("Certificate")
                    val dns = HashSet<String>()
                    for (j in 0 until certNodes.length) {
                        val cert = parsePem(certNodes.item(j).textContent) ?: continue
                        dns.add(canonicalDn(cert.subjectX500Principal))
                    }
                    if (dns.isNotEmpty()) out.add(file.name to dns)
                }
            } catch (e: Exception) {
                SystemLogger.warning("KeyboxInspector.signerChains: skipping ${file.name}", e)
            }
        }
        return out
    }

    /**
     * RFC 2253 canonical form of a DN, so subject/issuer strings compare regardless of encoding
     * quirks.
     */
    fun canonicalDn(p: javax.security.auth.x500.X500Principal): String =
        p.getName(javax.security.auth.x500.X500Principal.CANONICAL)

    /**
     * The security level a batch certificate was provisioned for, as Google's attestation
     * provisioning writes it into the certificate's own subject. Each security level of a device is
     * a separately provisioned secure element with its own batch key, and the level is named in the
     * subject: `TEE` for a TrustedEnvironment batch key, `StrongBox` for a StrongBox one.
     *
     * Two spellings are in the field, so both are read. A factory-provisioned batch key puts it in
     * `title` (OID 2.5.4.12) beside a `serialNumber`; a remotely provisioned (RKP) one puts it in
     * `O` (2.5.4.10) beside a `CN`. Both forms turn up in keyboxes, and both levels occur in each
     * form — a Pixel 7 reads `O=TEE,CN=94968d0f…` and `O=StrongBox,CN=c6172164…`, while a Pixel 6's
     * StrongBox is factory-provisioned and reads `title=StrongBox,serialNumber=06842f84…`.
     *
     * This is also what a verifier reads: an attested key's leaf is issued by the batch key, so its
     * issuer names a level, and the attestation record inside that same leaf names one too. A leaf
     * that says TEE in its issuer and StrongBox in its record could not have come from hardware.
     *
     * Returns the level verbatim, or "" when the certificate names none (the oldest keyboxes carry
     * a bare `serialNumber` and nothing else).
     */
    fun batchLevel(cert: X509Certificate): String =
        try {
            val name = X500Name.getInstance(cert.subjectX500Principal.encoded)
            val rdn =
                name.getRDNs(BCStyle.O).firstOrNull() ?: name.getRDNs(BCStyle.T).firstOrNull()
            rdn?.first?.value?.let { IETFUtils.valueToString(it) }.orEmpty()
        } catch (e: Exception) {
            ""
        }

    private fun inspectKey(ke: Element): JSONObject {
        val algoAttr = ke.getAttribute("algorithm")
        val out = JSONObject().put("algorithm", algoAttr.ifBlank { "?" })
        // The TA looks this attribute up with an exact, case-sensitive match (rust/teesim-km/
        // src/attest.rs compares it to "rsa" or "ecdsa"), so "ECDSA", " ecdsa" or "EC" parses
        // here and is then silently invisible to the thing that signs with it. Flag it: a keybox
        // whose only key is spelled wrong loads as "no key at all".
        if (algoAttr != "rsa" && algoAttr != "ecdsa") out.put("algorithmRecognized", false)

        val priv = firstChild(ke, "PrivateKey")
        val privPem = priv?.textContent?.trim()?.takeIf { it.contains("-----BEGIN") }
        out.put("privateKeyPresent", privPem != null)

        val certParent = firstChild(ke, "CertificateChain") ?: ke
        val certNodes = certParent.getElementsByTagName("Certificate")
        // What the file SAYS it holds. <NumberOfCertificates> is a CHILD ELEMENT of the chain, not
        // an attribute, and it is worth reporting when it disagrees with what is actually in there:
        // a keybox trimmed by hand keeps the original count and a reader should see the seam.
        val declared = firstChild(certParent, "NumberOfCertificates")?.textContent?.trim()
        if (!declared.isNullOrEmpty()) {
            out.put("declaredCerts", declared.toIntOrNull() ?: -1)
            if (declared.toIntOrNull() != certNodes.length) out.put("countMismatch", true)
        }

        // Parse every slot; a null keeps its position so the signature pairing (cert[i] signed by
        // cert[i+1], the top cert self-signed) stays aligned even when one cert fails to decode.
        val parsed = ArrayList<X509Certificate?>()
        for (i in 0 until certNodes.length) parsed.add(parsePem(certNodes.item(i).textContent))
        val valid = parsed.filterNotNull()

        val revChecked = RevocationList.available()
        val certs = JSONArray()
        var anyRevoked = false
        var chainVerified = valid.isNotEmpty() && valid.size == parsed.size
        for (i in parsed.indices) {
            val cert = parsed[i]
            if (cert == null) {
                certs.put(JSONObject().put("index", i).put("error", "could not parse certificate"))
                chainVerified = false
                continue
            }
            val j = certJson(i, cert)

            // Cryptographic linkage: every cert is signed by the next one up; a self-signed root
            // signs itself. When the top cert is not self-signed the real root is not embedded (the
            // chain ends at an intermediate) — there is nothing in-chain to check it against, so
            // leave it and let RootPublicKey.authorityOf decide its trust.
            val isTop = i == parsed.size - 1
            val selfSigned = cert.subjectX500Principal == cert.issuerX500Principal
            val parentKey =
                when {
                    isTop && !selfSigned -> null
                    isTop -> cert.publicKey
                    else -> parsed[i + 1]?.publicKey
                }
            val sigValid = parentKey?.let {
                try {
                    cert.verify(it)
                    true
                } catch (_: Exception) {
                    false
                }
            }
            if (sigValid != null) j.put("signatureValid", sigValid)
            if (sigValid == false) chainVerified = false

            j.put("revocationChecked", revChecked)
            if (revChecked) {
                val rev = RevocationList.status(cert.serialNumber)
                if (rev != null) {
                    anyRevoked = true
                    j.put("revoked", true)
                        .put("revocationStatus", rev.optString("status", "REVOKED"))
                        .put("revocationReason", rev.optString("reason", ""))
                } else {
                    j.put("revoked", false)
                }
            }
            certs.put(j)
        }

        val authority = RootPublicKey.authorityOf(valid)
        // Tag the top-most parsed cert with the verdict, so the root row can show it.
        val topIndex = parsed.indexOfLast { it != null }
        if (topIndex >= 0) certs.optJSONObject(topIndex)?.put("rootAuthority", authority)

        out.put(
            "privateKey",
            KeyboxDetail.privateKey(privPem, ke.getAttribute("algorithm"), parsed.firstOrNull()),
        )
        // The level this chain's batch (signing) certificate was provisioned for, so the WebUI can
        // say whether a keybox belongs in a profile's keybox slot or in the device-wide StrongBox
        // setting. Only the signing certificate carries it; the intermediates above are shared
        // across levels.
        out.put("batchLevel", valid.firstOrNull()?.let { batchLevel(it) }.orEmpty())
        out.put("chainLength", certNodes.length)
        out.put("certs", certs)
        out.put("linkage", linkage(valid))
        out.put("rootAuthority", authority)
        out.put("googleSigned", authority == RootPublicKey.GOOGLE)
        out.put("chainVerified", chainVerified)
        out.put("revoked", anyRevoked)
        out.put("revocationChecked", revChecked)
        return out
    }

    private fun certJson(index: Int, cert: X509Certificate): JSONObject {
        val now = System.currentTimeMillis()
        val (keyAlgo, keySize) = keyInfo(cert)
        val out =
            JSONObject()
                .put("index", index)
                // KeyboxDetail.dn, not X500Principal.name: the latter prints every attribute type
                // it does not know as hex DER, and Google's DNs are mostly those types.
                .put("subject", KeyboxDetail.dn(cert.subjectX500Principal))
                .put("issuer", KeyboxDetail.dn(cert.issuerX500Principal))
                // The common names as well as the full DNs: a chain is read by who signed whom, and
                // that is the part of a name a reader recognises. The DN stays, in the detail.
                .putOpt("subjectCn", KeyboxDetail.commonName(cert.subjectX500Principal))
                .putOpt("issuerCn", KeyboxDetail.commonName(cert.issuerX500Principal))
                .put("serial", cert.serialNumber.toString(16))
                .put("notBefore", cert.notBefore.time)
                .put("notAfter", cert.notAfter.time)
                .put("expired", cert.notAfter.time < now)
                .put("notYetValid", cert.notBefore.time > now)
                .put("sigAlg", cert.sigAlgName)
                .put("keyAlgorithm", keyAlgo)
                .put("keySize", keySize)
                .put("isCa", cert.basicConstraints >= 0)
                .put("selfSigned", cert.subjectX500Principal == cert.issuerX500Principal)
        // Extensions and fingerprints live in KeyboxDetail; fold them into the same row so the
        // WebUI reads one object per certificate.
        val more = KeyboxDetail.details(cert)
        for (k in more.keys()) out.put(k, more.get(k))
        return out
    }

    private fun keyInfo(cert: X509Certificate): Pair<String, Int> =
        when (val pk = cert.publicKey) {
            is RSAPublicKey -> "RSA" to pk.modulus.bitLength()
            is ECPublicKey -> "EC" to pk.params.curve.field.fieldSize
            else -> (pk.algorithm ?: "?") to 0
        }

    /** "ok" when each cert's issuer is the next cert's subject; "broken" otherwise. */
    private fun linkage(chain: List<X509Certificate>): String {
        if (chain.isEmpty()) return "empty"
        if (chain.size == 1) return "single"
        for (i in 0 until chain.size - 1) {
            if (chain[i].issuerX500Principal != chain[i + 1].subjectX500Principal) return "broken"
        }
        return "ok"
    }

    /**
     * The certificate in [text]: its CERTIFICATE block wherever it sits, since `openssl pkcs12`
     * prints bag attributes in front of it, else the first block, else the text as bare base64.
     */
    private fun parsePem(text: String): X509Certificate? =
        try {
            val blocks = KeyboxDetail.pemBlocks(text)
            val body =
                (blocks.firstOrNull { it.label == "CERTIFICATE" } ?: blocks.firstOrNull())
                    ?.body
                    .let { it ?: text }
                    .replace(Regex("\\s"), "")
            if (body.isEmpty()) null
            else
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(body)))
                    as X509Certificate
        } catch (e: Exception) {
            null
        }

    /** A DocumentBuilder with DTD/external-entity processing off — it parses an untrusted file. */
    private fun newSafeBuilder() =
        DocumentBuilderFactory.newInstance()
            .apply {
                isNamespaceAware = false
                for (f in
                    listOf(
                        "http://apache.org/xml/features/disallow-doctype-decl" to true,
                        "http://xml.org/sax/features/external-general-entities" to false,
                        "http://xml.org/sax/features/external-parameter-entities" to false,
                    )) {
                    try {
                        setFeature(f.first, f.second)
                    } catch (_: Exception) {}
                }
                isExpandEntityReferences = false
            }
            .newDocumentBuilder()

    private fun firstChild(parent: Element, tag: String): Element? {
        val n = parent.getElementsByTagName(tag)
        return if (n.length > 0) n.item(0) as? Element else null
    }

    private fun fail(msg: String) = JSONObject().put("ok", false).put("error", msg)
}
