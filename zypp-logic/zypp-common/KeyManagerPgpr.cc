/*---------------------------------------------------------------------\
|                          ____ _   __ __ ___                          |
|                         |__  / \ / / . \ . \                         |
|                           / / \ V /|  _/  _/                         |
|                          / /__ | | | | | |                           |
|                         /_____||_| |_| |_|                           |
|                                                                      |
\---------------------------------------------------------------------*/
/** \file	zypp-common/KeyManagerPgpr.cc
 *
 *  The libpgpr implementation of the pgp::Backend interface.
 *
 *  \section store Keyring store
 *  The keyring is a directory holding one file per primary key:
 *  \c "<fingerprint>.key" contains the binary OpenPGP certificate. The
 *  store is exclusively managed by this backend (it is \b not GnuPG home
 *  directory compatible), which allows to keep it in a normalised form:
 *  secret key material, certificates which do not parse cleanly and
 *  subkeys without a valid binding signature of the primary key are
 *  rejected on import; self-signatures which do not verify are dropped
 *  and superseded ones are removed (\ref canonicalizeCert). Third-party
 *  certifications are kept as they are (libpgpr cannot verify them).
 *  Export re-armors the stored certificate. Unlike gpgme's MINIMAL export
 *  it keeps the third-party certifications; this does not affect the rpm
 *  \c gpg-pubkey release, which only depends on self-signatures (P0 spike
 *  report, Gate B).
 *
 *  \section created created() semantics
 *  PublicKeyData::created() keeps the gpgme backend semantics: the date
 *  of the newest signature on the first user ID, third-party
 *  certifications included (\ref createdFromFirstUid, cf.
 *  PublicKeyData::Impl::fromGpgmeKey). Subkey binding renewals do \b not
 *  change it; libzypp detects them via the subkey expiry dates
 *  (bsc#1284494, see KeyRenewalSubkey_test and KeyRing_test).
 *
 *  rpm uses the certificate modification time (newest verified
 *  self-signature over all sections, \c pgprItemModificationTime) for the
 *  \c gpg-pubkey release, so after a subkey renewal created() and the rpm
 *  release differ, as they do with gpgme (P0 spike report, Gate A).
 *  Switching created() to the modification time would remove this drift
 *  but changes libzypp's key renewal semantics; it is a separate upstream
 *  decision and intentionally not part of the backend swap.
 *
 *  \section signatures Key signatures
 *  PublicKeyData::signatures() follows gpgme: the signatures on the first
 *  user ID except the first one, with the issuer name if the issuer is in
 *  the same keyring.
 *
 *  \section differences Known differences to the gpgme backend
 *  This backend only supports what signature verification needs. The
 *  differences, checked by PgpBackendParity_test (see its allow list,
 *  tests/zypp/data/PgpParity/allow), are:
 *  \li Encryption-only subkeys (ElGamal, ECDH) are not listed in
 *  subkeys(): libpgpr does not parse their key material.
 *  \li Export keeps expired subkeys and third-party certifications.
 *  \li The "first" user ID is the first one in the certificate; gpg puts
 *  the primary user ID first. On keys with several user IDs name() and
 *  created() can differ.
 *  \li Secret key files are rejected; gpgme fails the import too, but
 *  leaves the public key in the keyring.
 *  \li Keys gpg cannot handle (ML-DSA) are supported; v3 keys are
 *  rejected by both, but gpgme reports a v3-only import as success.
 *  \li algoName() of Ed448 keys reads "EdDSA 456" (gpgme: "EdDSA 448").
 *
 *  \section verify Verification
 *  Detached signatures are parsed with libpgpr, the signer (primary key
 *  or subkey) is resolved against the keyring (libpgpr does not do this
 *  itself) and the file digest is checked with pgprVerifySignature.
 *  Hash algorithm policy: MD5 is rejected, everything else gpg accepts
 *  is verified (SHA-1 included, to keep behavior identical to the gpgme
 *  backend; P0 spike report, Gate D).
 */
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include "KeyRingException.h"

#include "private/pgp_backend_p.h"

#include <zypp-core/base/LogTools.h>
#include <zypp-core/base/String.h>
#include <zypp-core/fs/PathInfo.h>

#include <pgpr.h>

using std::endl;

#undef  ZYPP_BASE_LOGGER_LOGGROUP
#define ZYPP_BASE_LOGGER_LOGGROUP "zypp::gpg"

///////////////////////////////////////////////////////////////////
namespace zypp
{ /////////////////////////////////////////////////////////////////

  namespace pgp
  { ///////////////////////////////////////////////////////////////

    namespace
    {
      using FILEPtr = std::unique_ptr<FILE, int(*)(FILE*)>;

      // OpenPGP packet tags (values from the internal pgprPkt tags; the
      // public API does not expose them).
      constexpr int PKT_SIGNATURE       = 2;
      constexpr int PKT_SECRET_KEY      = 5;
      constexpr int PKT_PUBLIC_KEY      = 6;
      constexpr int PKT_SECRET_SUBKEY   = 7;
      constexpr int PKT_USER_ID         = 13;
      constexpr int PKT_PUBLIC_SUBKEY   = 14;
      constexpr int PKT_USER_ATTRIBUTE  = 17;

      constexpr int HASHALGO_MD5        = 1;

      /** RAII wrappers for libpgpr results. */
      struct ItemFree
      {
        void operator()( pgprItem i ) const { if ( i ) pgprItemFree( i ); }
      };
      using ItemPtr = std::unique_ptr<std::remove_pointer_t<pgprItem>, ItemFree>;

      bool canonicalizeCert( ByteArray & cert_r, ItemPtr & key_r );

      std::string hexUpper( const uint8_t * data, size_t len )
      {
        static const char digits[] = "0123456789ABCDEF";
        std::string ret;
        ret.reserve( 2 * len );
        for ( size_t i = 0; i < len; ++i ) {
          ret += digits[data[i] >> 4];
          ret += digits[data[i] & 0xf];
        }
        return ret;
      }

      bool isAllZero( const uint8_t * data, size_t len )
      {
        for ( size_t i = 0; i < len; ++i )
          if ( data[i] )
            return false;
        return true;
      }

      /** The (long) key ID of an item, uppercase hex, empty if unknown. */
      std::string keyIdOf( pgprItem item )
      {
        const uint8_t * id = pgprItemKeyID( item );
        if ( not id || isAllZero( id, 8 ) )
          return {};
        return hexUpper( id, 8 );
      }

      /** The key or signature issuer fingerprint, uppercase hex, empty if unknown. */
      std::string fingerprintOf( pgprItem item )
      {
        size_t len = 0;
        const uint8_t * fp = pgprItemKeyFingerprint( item, &len, nullptr );
        if ( not fp || not len )
          return {};
        return hexUpper( fp, len );
      }

      /** bsc#1100427: the signature id is the last 16 chars of the signer
       * fingerprint (or the issuer key id, which already is 16 chars). */
      std::string signatureIdOf( pgprItem sig )
      {
        std::string id = fingerprintOf( sig );
        if ( id.empty() )
          id = keyIdOf( sig );
        if ( id.size() > 16 )
          id = id.substr( id.size() - 16 );
        return id;
      }

      /** Decode one OpenPGP packet frame, mirroring libpgpr's internal
       * pgprDecodePkt length rules (indefinite and partial length encodings
       * are rejected). \a total_r is the complete packet length. */
      bool framePkt( const uint8_t * buf, size_t avail, int & tag_r, size_t & total_r )
      {
        if ( avail < 2 || not ( buf[0] & 0x80 ) )
          return false;

        size_t hlen = 0;	// header length
        size_t dlen = 0;	// body length

        if ( buf[0] & 0x40 ) {
          // new format
          tag_r = buf[0] & 0x3f;
          if ( buf[1] < 192 ) {
            hlen = 2;  dlen = buf[1];
          } else if ( buf[1] < 224 ) {
            if ( avail < 3 )
              return false;
            hlen = 3;  dlen = ((size_t(buf[1]) - 192) << 8) + buf[2] + 192;
          } else if ( buf[1] == 255 && buf[2] == 0 ) {
            if ( avail < 6 )
              return false;
            hlen = 6;  dlen = (size_t(buf[3]) << 16) | (size_t(buf[4]) << 8) | buf[5];
          } else {
            return false;	// partial body length or oversize
          }
        } else {
          // old format
          tag_r = ( buf[0] >> 2 ) & 0x0f;
          size_t lfs = size_t(1) << ( buf[0] & 0x03 );	// length field size
          if ( lfs == 8 || avail < lfs + 1 )
            return false;	// indefinite or 64bit length
          hlen = lfs + 1;	// complete header including the tag octet
          if ( lfs == 1 )
            dlen = buf[1];
          else if ( lfs == 2 )
            dlen = (size_t(buf[1]) << 8) | buf[2];
          else if ( buf[1] == 0 )	// 4 octet field used as 3 octet value
            dlen = (size_t(buf[2]) << 16) | (size_t(buf[3]) << 8) | buf[4];
          else
            return false;
        }

        if ( avail - hlen < dlen )
          return false;
        total_r = hlen + dlen;
        return true;
      }

      /** One top level OpenPGP packet inside a byte buffer. */
      struct Pkt
      {
        int    tag;
        size_t off;   ///< offset of the packet header
        size_t len;   ///< total packet length (header + body)
      };

      /** Enumerate the complete top level packets at the front of the buffer,
       * skipping leading whitespace. Stops at the first framing error;
       * \a endOff_r reports the offset behind the last walked packet. */
      std::vector<Pkt> walkPkts( const uint8_t * buf, size_t len, size_t * endOff_r = nullptr )
      {
        std::vector<Pkt> ret;
        size_t off = 0;
        while ( off < len && std::isspace( buf[off] ) )
          ++off;
        while ( off < len ) {
          int tag = 0;
          size_t pktlen = 0;
          if ( not framePkt( buf + off, len - off, tag, pktlen ) )
            break;
          ret.push_back( { tag, off, pktlen } );
          off += pktlen;
        }
        if ( endOff_r )
          *endOff_r = off;
        return ret;
      }

      /** Whether everything from \a off on is whitespace. */
      bool tailIsBlank( const uint8_t * buf, size_t len, size_t off )
      {
        while ( off < len && std::isspace( buf[off] ) )
          ++off;
        return off == len;
      }

      /** The signatures on the first user ID of \a cert_r, in store order
       * (self-signatures and third-party certifications; the issuer name is
       * filled in later, see KeyManagerPgpr::listKeys). */
      std::vector<pgp::SignatureInit> firstUidSignatures( const ByteArray & cert_r )
      {
        std::vector<pgp::SignatureInit> ret;
        const uint8_t * buf = reinterpret_cast<const uint8_t *>( cert_r.data() );
        const std::vector<Pkt> pkts = walkPkts( buf, cert_r.size() );
        bool inFirstUid = false;
        for ( const auto & pkt : pkts )
        {
          if ( pkt.tag == PKT_USER_ID or pkt.tag == PKT_USER_ATTRIBUTE ) {
            if ( inFirstUid )
              break;		// a later user ID: its signatures do not count
            inFirstUid = true;
            continue;
          }
          if ( pkt.tag == PKT_PUBLIC_SUBKEY )
            break;		// end of the user ID sections
          if ( inFirstUid and pkt.tag == PKT_SIGNATURE ) {
            pgprItem sig = nullptr;
            if ( pgprSignatureParse( buf + pkt.off, pkt.len, &sig, nullptr ) == PGPR_OK and sig ) {
              pgp::SignatureInit s;
              s.id      = keyIdOf( sig );
              s.created = Date( pgprItemCreationTime( sig ) );
              s.expires = Date( pgprItemExpirationTime( sig ) );
              pgprItemFree( sig );
              ret.push_back( std::move( s ) );
            }
          }
        }
        return ret;
      }

      /** The date of the latest signature on the first user ID, the value
       * gpgme reports as the key creation date (see
       * PublicKeyData::Impl::fromGpgmeKey): subkey binding signatures do not
       * change it, renewals of the user ID self-signature do. Falls back to
       * the key creation time when the certificate has no user ID
       * signature. */
      Date createdFromFirstUid( const std::vector<pgp::SignatureInit> & sigs_r, pgprItem key_r )
      {
        Date created { pgprItemCreationTime( key_r ) };
        for ( const auto & sig : sigs_r )
          if ( sig.created > created )
            created = sig.created;
        return created;
      }

      /** A span of packets forming one certificate (starting at a key packet). */
      struct CertSpan { size_t off; size_t len; };

      /** Split a packet stream into certificates (spans starting at a public
       * or secret key packet). \a clean_r reports whether the stream parsed
       * through to its (whitespace padded) end. */
      bool splitCerts( const uint8_t * buf, size_t len, std::vector<CertSpan> & certs_r, bool & clean_r )
      {
        size_t endOff = 0;
        const std::vector<Pkt> pkts = walkPkts( buf, len, &endOff );
        for ( const auto & pkt : pkts ) {
          if ( pkt.tag == PKT_PUBLIC_KEY || pkt.tag == PKT_SECRET_KEY )
            certs_r.push_back( { pkt.off, pkt.len } );
          else if ( certs_r.empty() ) {
            clean_r = false;
            return false;	// leading packets without a key
          } else
            certs_r.back().len += pkt.len;
        }
        clean_r = not pkts.empty() && tailIsBlank( buf, len, endOff );
        return not certs_r.empty();
      }

      /** Concatenate the listed packet ranges. */
      ByteArray buildFromPkts( const char * buf, std::vector<Pkt> & pkts )
      {
        ByteArray ret;
        for ( const auto & pkt : pkts )
          ret.insert( ret.end(), buf + pkt.off, buf + pkt.off + pkt.len );
        return ret;
      }

      bool isSectionStart( int tag )
      { return tag == PKT_USER_ID || tag == PKT_USER_ATTRIBUTE || tag == PKT_PUBLIC_SUBKEY; }

      /** The algoName gpg reports ("<ALGO> <bits>", "?" if unknown). */
      std::string algoNameOf( pgprItem item )
      {
        int algo = pgprItemPubkeyAlgo( item );
        int info = pgprItemPubkeyAlgoInfo( item );	// RSA/DSA: bits; ECDSA/EdDSA: curve id
        auto curveBits = []( int curve ) -> int {
          switch ( curve ) {
            case PGPRCURVE_NIST_P_256:       return 256;
            case PGPRCURVE_NIST_P_384:       return 384;
            case PGPRCURVE_NIST_P_521:       return 521;
            case PGPRCURVE_BRAINPOOL_P256R1: return 256;
            case PGPRCURVE_BRAINPOOL_P384R1: return 384;
            case PGPRCURVE_BRAINPOOL_P512R1: return 512;
            case PGPRCURVE_ED25519:          return 255;
            case PGPRCURVE_CURVE25519:       return 255;
            case PGPRCURVE_ED448:            return 456;
            case PGPRCURVE_X448:             return 456;
            default:                         return 0;
          }
        };
        const char * name = nullptr;
        int bits = 0;
        switch ( algo ) {
          case PGPRPUBKEYALGO_RSA:
          case PGPRPUBKEYALGO_RSA_ENCRYPT:
          case PGPRPUBKEYALGO_RSA_SIGN:          name = "RSA";     bits = info;            break;
          case PGPRPUBKEYALGO_DSA:               name = "DSA";     bits = info;            break;
          case PGPRPUBKEYALGO_ELGAMAL:
          case PGPRPUBKEYALGO_ELGAMAL_ENCRYPT:   name = "Elgamal"; bits = info;            break;
          case PGPRPUBKEYALGO_DH:                name = "DH";      bits = info;            break;
          case PGPRPUBKEYALGO_EC:                name = "ECDH";    bits = curveBits(info); break;
          case PGPRPUBKEYALGO_ECDSA:             name = "ECDSA";   bits = curveBits(info); break;
          case PGPRPUBKEYALGO_EDDSA:             name = "EdDSA";   bits = curveBits(info); break;
          case PGPRPUBKEYALGO_X25519:            name = "X25519";  break;
          case PGPRPUBKEYALGO_X448:              name = "X448";    break;
          case PGPRPUBKEYALGO_ED25519:           name = "Ed25519"; break;
          case PGPRPUBKEYALGO_ED448:             name = "Ed448";   break;
          case PGPRPUBKEYALGO_MLDSA65_ED25519:   name = "ML-DSA-65"; break;
          case PGPRPUBKEYALGO_MLDSA87_ED448:     name = "ML-DSA-87"; break;
          default: return "?";
        }
        std::string ret( name );
        if ( bits )
          ret += " " + std::to_string( bits );
        return ret;
      }

      /** Read the whole file; nullopt if it cannot be read. */
      std::optional<ByteArray> readFile( const Pathname & path_r )
      {
        FILEPtr file( fopen( path_r.c_str(), "rb" ), fclose );
        if ( not file )
          return std::nullopt;
        ByteArray ret;
        char buf[8192];
        size_t n = 0;
        while ( ( n = fread( buf, 1, sizeof(buf), file.get() ) ) > 0 )
          ret.insert( ret.end(), buf, buf + n );
        return ret;
      }

      /** Initialize libpgpr once per process. Parser leniency is enabled so
       * that foreign signed subkey bindings do not make a whole certificate
       * unusable; the import normalisation drops such subkeys (gpg parity). */
      void initPgpr()
      {
        static std::once_flag once;
        std::call_once( once, [](){
          if ( pgprInitCrypto() != PGPR_OK )
            ZYPP_THROW( KeyRingException( "Failed to initialize libpgpr crypto support." ) );
          pgprSetParseLax( 1 );
        } );
      }

      ///////////////////////////////////////////////////////////////////
      // import normalisation
      ///////////////////////////////////////////////////////////////////

      enum class CertRC { Ok, Secret, Rejected };

      /** Parse \a cert into a key item. */
      ItemPtr parseCert( const ByteArray & cert_r )
      {
        pgprItem raw = nullptr;
        if ( pgprPubkeyParse( reinterpret_cast<const uint8_t *>( cert_r.data() ), cert_r.size(), &raw, nullptr ) != PGPR_OK )
          return nullptr;
        return ItemPtr( raw );
      }

      /** Parse the first packet of \a cert into the primary key id. */
      bool certKeyId( const ByteArray & cert_r, pgprKeyID_t keyid_r )
      {
        return pgprPubkeyKeyID( reinterpret_cast<const uint8_t *>( cert_r.data() ), cert_r.size(), keyid_r ) == PGPR_OK;
      }

      /** Normalise one certificate the way gpg's import stores it:
       * - reject secret key certificates (libpgpr is verification only)
       * - drop signature packets libpgpr cannot parse
       * - drop self-signatures which do not verify (gpg drops them; libpgpr
       *   would reject the whole certificate)
       * - drop subkeys not bound by a signature of the primary key (gpg
       *   drops foreign or broken bindings)
       *
       * On success \a cert_r holds the normalised bytes and \a key_r the
       * parsed primary key. */
      CertRC normalizeCert( const uint8_t * buf, size_t len, ByteArray & cert_r, ItemPtr & key_r )
      {
        size_t walked = 0;
        std::vector<Pkt> pkts = walkPkts( buf, len, &walked );
        if ( pkts.empty() || pkts.front().off != 0 || walked != len || pkts.front().tag != PKT_PUBLIC_KEY )
          return CertRC::Rejected;
        for ( const auto & pkt : pkts ) {
          if ( pkt.tag == PKT_SECRET_KEY || pkt.tag == PKT_SECRET_SUBKEY ) {
            ERR << "Importing secret keys is not supported by the libpgpr OpenPGP backend." << endl;
            return CertRC::Secret;
          }
        }

        ByteArray cert = buildFromPkts( reinterpret_cast<const char *>( buf ), pkts );

        // Drop signature packets libpgpr cannot parse at all.
        {
          std::vector<Pkt> keep;
          keep.reserve( pkts.size() );
          for ( const auto & pkt : pkts ) {
            if ( pkt.tag == PKT_SIGNATURE ) {
              pgprItem raw = nullptr;
              if ( pgprSignatureParse( reinterpret_cast<const uint8_t *>( cert.data() ) + pkt.off, pkt.len, &raw, nullptr ) != PGPR_OK ) {
                WAR << "Dropping unparseable signature packet from imported key." << endl;
                continue;
              }
              pgprItemFree( raw );	// parsed fine, we only needed the check
            }
            keep.push_back( pkt );
          }
          cert = buildFromPkts( cert.data(), keep );
        }

        // Peel self-signatures which do not verify. libpgpr does not tell
        // which one failed, so peel the newest self-signature packet until
        // the certificate parses (small loop over the few signatures keys
        // usually have).
        key_r = parseCert( cert );
        for ( int guard = 0; not key_r && guard < 100; ++guard ) {
          std::vector<Pkt> cur = walkPkts( reinterpret_cast<const uint8_t *>( cert.data() ), cert.size() );
          pgprKeyID_t primaryId;
          if ( not certKeyId( cert, primaryId ) )
            break;	// structurally broken, no signature to blame
          ssize_t victim = -1;
          for ( size_t i = 0; i < cur.size(); ++i ) {
            if ( cur[i].tag != PKT_SIGNATURE )
              continue;
            pgprItem raw = nullptr;
            if ( pgprSignatureParse( reinterpret_cast<const uint8_t *>( cert.data() ) + cur[i].off, cur[i].len, &raw, nullptr ) != PGPR_OK )
              continue;
            const uint8_t * issuer = pgprItemKeyID( raw );
            if ( issuer && memcmp( issuer, primaryId, 8 ) == 0 )
              victim = (ssize_t)i;
            pgprItemFree( raw );
          }
          if ( victim < 0 )
            break;
          WAR << "Dropping self-signature which does not verify from imported key." << endl;
          std::vector<Pkt> keep;
          for ( ssize_t i = 0; i < (ssize_t)cur.size(); ++i )
            if ( i != victim )
              keep.push_back( cur[i] );
          cert = buildFromPkts( cert.data(), keep );
          key_r = parseCert( cert );
        }
        if ( not key_r )
          return CertRC::Rejected;

        // Drop subkey sections without a binding signature issued by the
        // primary key. Foreign signed bindings are ignored by the lax parser
        // and broken self signed ones were peeled above.
        {
          pgprKeyID_t primaryId;
          certKeyId( cert, primaryId );
          std::vector<Pkt> cur = walkPkts( reinterpret_cast<const uint8_t *>( cert.data() ), cert.size() );
          std::vector<bool> keepPkt( cur.size(), true );
          size_t section = cur.size();	// index of the current section start
          bool sectionBound = false;
          auto flushSection = [&]() {
            if ( section < cur.size() && cur[section].tag == PKT_PUBLIC_SUBKEY && not sectionBound ) {
              WAR << "Dropping unbound subkey from imported key." << endl;
              for ( size_t i = section; i < cur.size(); ++i ) {
                if ( i > section && isSectionStart( cur[i].tag ) )
                  break;
                keepPkt[i] = false;
              }
            }
          };
          for ( size_t i = 0; i < cur.size(); ++i ) {
            if ( isSectionStart( cur[i].tag ) ) {
              flushSection();
              section = i;
              sectionBound = false;
              continue;
            }
            if ( cur[i].tag == PKT_SIGNATURE && section < cur.size() && cur[section].tag == PKT_PUBLIC_SUBKEY && not sectionBound ) {
              pgprItem raw = nullptr;
              if ( pgprSignatureParse( reinterpret_cast<const uint8_t *>( cert.data() ) + cur[i].off, cur[i].len, &raw, nullptr ) != PGPR_OK )
                continue;
              const uint8_t * issuer = pgprItemKeyID( raw );
              if ( pgprItemSignatureType( raw ) == PGPRSIGTYPE_SUBKEY_BINDING
                   && issuer && memcmp( issuer, primaryId, 8 ) == 0 )
                sectionBound = true;
              pgprItemFree( raw );
            }
          }
          flushSection();

          if ( std::find( keepPkt.begin(), keepPkt.end(), false ) != keepPkt.end() ) {
            std::vector<Pkt> keep;
            for ( size_t i = 0; i < cur.size(); ++i )
              if ( keepPkt[i] )
                keep.push_back( cur[i] );
            cert = buildFromPkts( cert.data(), keep );
            key_r = parseCert( cert );
            if ( not key_r )
              return CertRC::Rejected;
          }
        }

        // Canonical form: drop duplicated and superseded self-signatures, so
        // that merging an older version of a key does not change the store
        // (and hence the exported) bytes (see \ref canonicalizeCert).
        if ( not canonicalizeCert( cert, key_r ) )
          return CertRC::Rejected;

        cert_r = std::move( cert );
        return CertRC::Ok;
      }

      /** Byte-identical packet content. */
      bool samePktBytes( const char * buf, const Pkt & a, const Pkt & b )
      {
        return a.len == b.len && memcmp( buf + a.off, buf + b.off, a.len ) == 0;
      }

      /** Canonicalise an assembled certificate:
       * - drop byte identical duplicate signature packets in a section
       * - drop self-signatures which are superseded by a newer signature of
       *   the same type in the same section (gpg replaces older
       *   self-signatures when merging; revocations are never superseded and
       *   third party signatures are kept as they are)
       *
       * A canonical store makes merging idempotent: importing an older
       * version of a key leaves the exported bytes unchanged, which is what
       * the rpm gpg-pubkey update logic compares.
       * On success \a cert_r / \a key_r hold the canonicalised certificate. */
      bool canonicalizeCert( ByteArray & cert_r, ItemPtr & key_r )
      {
        std::vector<Pkt> cur = walkPkts( reinterpret_cast<const uint8_t *>( cert_r.data() ), cert_r.size() );
        pgprKeyID_t primaryId;
        if ( not certKeyId( cert_r, primaryId ) )
          return false;

        // collect the packet indices per section (the primary key section
        // holds everything before the first section start packet)
        std::vector<std::vector<size_t>> sections;
        sections.emplace_back();
        for ( size_t i = 0; i < cur.size(); ++i )
        {
          if ( isSectionStart( cur[i].tag ) )
            sections.emplace_back();
          sections.back().push_back( i );
        }

        std::vector<bool> drop( cur.size(), false );
        struct SelfSig { int type; int64_t time; size_t idx; };
        for ( const auto & sect : sections )
        {
          // duplicate signature packets
          for ( size_t a = 0; a < sect.size(); ++a )
          {
            if ( drop[sect[a]] || cur[sect[a]].tag != PKT_SIGNATURE )
              continue;
            for ( size_t b = a + 1; b < sect.size(); ++b )
              if ( not drop[sect[b]] and cur[sect[b]].tag == PKT_SIGNATURE
                   && samePktBytes( cert_r.data(), cur[sect[a]], cur[sect[b]] ) )
                drop[sect[b]] = true;
          }

          // superseded self-signatures
          std::vector<SelfSig> selfsigs;
          for ( size_t idx : sect )
          {
            if ( drop[idx] || cur[idx].tag != PKT_SIGNATURE )
              continue;
            pgprItem raw = nullptr;
            if ( pgprSignatureParse( reinterpret_cast<const uint8_t *>( cert_r.data() ) + cur[idx].off, cur[idx].len, &raw, nullptr ) != PGPR_OK )
              continue;
            const uint8_t * issuer = pgprItemKeyID( raw );
            const int type = pgprItemSignatureType( raw );
            const int64_t time = pgprItemCreationTime( raw );
            pgprItemFree( raw );
            if ( not issuer || memcmp( issuer, primaryId, 8 ) != 0 )
              continue;	// third party signatures are kept as they are
            if ( type == PGPRSIGTYPE_KEY_REVOKE || type == PGPRSIGTYPE_SUBKEY_REVOKE || type == PGPRSIGTYPE_CERT_REVOKE )
              continue;	// revocations are kept as they are
            selfsigs.push_back( { type, time, idx } );
          }
          for ( auto & s : selfsigs )
            for ( const auto & o : selfsigs )
              if ( &o != &s && o.type == s.type && ( o.time > s.time || ( o.time == s.time && o.idx < s.idx ) ) )
                drop[s.idx] = true;
        }

        if ( std::find( drop.begin(), drop.end(), true ) == drop.end() )
          return true;		// already canonical

        std::vector<Pkt> keep;
        for ( size_t i = 0; i < cur.size(); ++i )
          if ( not drop[i] )
            keep.push_back( cur[i] );
        ByteArray canon = buildFromPkts( cert_r.data(), keep );
        ItemPtr key = parseCert( canon );
        if ( not key )
          return false;
        cert_r = std::move( canon );
        key_r = std::move( key );
        return true;
      }
    } // namespace
    ///////////////////////////////////////////////////////////////////

    ///////////////////////////////////////////////////////////////////
    /// \class KeyManagerPgpr
    /// \brief libpgpr backend of the KeyManagerCtx.
    ///////////////////////////////////////////////////////////////////

    class KeyManagerPgpr : public Backend
    {
    public:
      explicit KeyManagerPgpr( const Pathname & keyring_r )
      : _keyring( keyring_r )
      {
        initPgpr();
      }

      Pathname homedir() const override
      { return _keyring; }

      std::list<PublicKeyData> listKeys() override;

      bool verify( const Pathname & file_r, const Pathname & signature_r ) override;

      bool exportKey( const std::string & id_r, ByteArray & keydata_r ) override;

      bool exportKeyByFpr( const std::string & fpr_r, ByteArray & keydata_r ) override;

      bool importKey( const Pathname & keyfile_r ) override;

      bool importKey( const ByteArray & keydata_r ) override;

      bool deleteKey( const std::string & id_r ) override;

      std::list<std::string> readSignatureFingerprints( const Pathname & signature_r ) override;

      std::list<std::string> readSignatureFingerprints( const ByteArray & keydata_r ) override;

    private:
      /** All keyring blob files (sorted by name). */
      std::vector<Pathname> listBlobs() const;

      /** Rewrite the store manifest watched for keyring data cache
       * invalidation (\ref pgp::backendWatchFiles). Its size changes with
       * every store change (the gpg backend achieves detection the same
       * way, via the size of pubring.kbx). */
      bool touchStore() const;

      /** Atomically write a stored certificate. */
      bool writeBlob( const std::string & fprLower_r, const ByteArray & cert_r ) const;

      /** Import the certs of a binary packet stream; returns the number of
       * certs stored, \a clean_r reports whether the stream parsed cleanly. */
      size_t importCertStream( const uint8_t * buf, size_t len, bool & clean_r );

      /** All signature items found in \a data (armored or binary). */
      static std::vector<ItemPtr> collectSignatures( const uint8_t * data, size_t len );

      Pathname _keyring;
    };

    ///////////////////////////////////////////////////////////////////
    // keyring store
    ///////////////////////////////////////////////////////////////////

    std::vector<Pathname> KeyManagerPgpr::listBlobs() const
    {
      std::vector<Pathname> ret;
      if ( _keyring.empty() )
        return ret;

      // Store manifest: "<seq> <size> <name>" per line. The sequence number
      // records the order in which the keys were imported; gpg lists keys in
      // that order and zypp uses the last key of a multi key file as the
      // main one (see PublicKey).
      std::vector<std::pair<std::string, long>> seqOf;	// (name, seq)
      long maxSeq = 0;
      if ( auto manifest = readFile( _keyring / pgp::storeManifestName() ) ) {
        std::istringstream in( std::string( manifest->data(), manifest->size() ) );
        std::string line;
        while ( std::getline( in, line ) ) {
          std::istringstream ls( line );
          std::string seq, size, name;
          if ( ls >> seq >> size >> name and not name.empty() ) {
            long s = 0;
            try { s = std::stol( seq ); } catch ( ... ) {}
            seqOf.emplace_back( name, s );
            if ( s > maxSeq )
              maxSeq = s;
          }
        }
      }

      std::vector<std::pair<long, std::string>> items;	// (seq, basename)
      filesystem::dirForEach( _keyring, [&items, &seqOf]( const Pathname & dir, const char * const name ) {
        const std::string fname( name );
        // the store's files only; skip engine config and temp leftovers
        if ( fname.size() > 4 && fname.compare( fname.size() - 4, 4, ".key" ) == 0
             && fname.compare( 0, 5, ".tmp." ) != 0
             && PathInfo( dir / name ).isFile() ) {
          long seq = 0;
          for ( const auto & entry : seqOf )
            if ( entry.first == fname ) { seq = entry.second; break; }
          items.emplace_back( seq, fname );
        }
        return true;
      } );
      // blobs missing from the manifest come last, in name order
      long next = maxSeq;
      std::sort( items.begin(), items.end(), []( const auto & a, const auto & b ){ return a.second < b.second; } );
      for ( auto & item : items )
        if ( not item.first )
          item.first = ++next;
      std::sort( items.begin(), items.end(), []( const auto & a, const auto & b ){ return a.first < b.first; } );
      for ( const auto & item : items )
        ret.push_back( _keyring / item.second );
      return ret;
    }

    bool KeyManagerPgpr::writeBlob( const std::string & fprLower_r, const ByteArray & cert_r ) const
    {
      if ( _keyring.empty() ) {
        ERR << "No keyring directory set." << endl;
        return false;
      }
      if ( not PathInfo( _keyring ).isDir() ) {
        if ( filesystem::assert_dir( _keyring, 0755 ) != 0 ) {
          ERR << "Failed to create keyring directory '" << _keyring << "'." << endl;
          return false;
        }
      }

      const Pathname path = _keyring / (fprLower_r + ".key");
      const Pathname tmp  = _keyring / (".tmp." + fprLower_r + "." + std::to_string( getpid() ) + ".key");
      {
        FILEPtr file( fopen( tmp.c_str(), "wb" ), fclose );
        if ( not file ) {
          ERR << "Failed to write '" << tmp << "'." << endl;
          return false;
        }
        if ( not cert_r.empty()
             && fwrite( cert_r.data(), 1, cert_r.size(), file.get() ) != cert_r.size() ) {
          ERR << "Failed to write '" << tmp << "'." << endl;
          filesystem::unlink( tmp );
          return false;
        }
      }
      if ( rename( tmp.c_str(), path.c_str() ) != 0 ) {
        ERR << "Failed to rename '" << tmp << "' to '" << path << "'." << endl;
        filesystem::unlink( tmp );
        return false;
      }
      if ( not touchStore() )
        WAR << "Failed to update the keyring store manifest." << endl;
      return true;
    }

    bool KeyManagerPgpr::touchStore() const
    {
      // keep the listBlobs order (import sequence) and renumber
      std::string manifest;
      long seq = 0;
      for ( const auto & blob : listBlobs() )
        manifest += str::numstring( ++seq ) + " " + str::numstring( PathInfo( blob ).size() ) + " " + blob.basename() + "\n";

      const Pathname path = _keyring / pgp::storeManifestName();
      const Pathname tmp  = _keyring / (".tmp.store." + std::to_string( getpid() ));
      {
        FILEPtr file( fopen( tmp.c_str(), "wb" ), fclose );
        if ( not file )
          return false;
        if ( fwrite( manifest.data(), 1, manifest.size(), file.get() ) != manifest.size() ) {
          filesystem::unlink( tmp );
          return false;
        }
      }
      if ( rename( tmp.c_str(), path.c_str() ) != 0 ) {
        filesystem::unlink( tmp );
        return false;
      }
      return true;
    }

    ///////////////////////////////////////////////////////////////////
    // import
    ///////////////////////////////////////////////////////////////////

    size_t KeyManagerPgpr::importCertStream( const uint8_t * buf, size_t len, bool & clean_r )
    {
      std::vector<CertSpan> spans;
      if ( not splitCerts( buf, len, spans, clean_r ) ) {
        if ( len )
          WAR << "No public key found in the import data." << endl;
        return 0;
      }

      size_t stored = 0;
      for ( const auto & span : spans ) {
        ByteArray cert;
        ItemPtr key;
        switch ( normalizeCert( buf + span.off, span.len, cert, key ) ) {
          case CertRC::Rejected:
            WAR << "Ignoring key which does not parse cleanly (v3 keys are not supported)." << endl;
            continue;
          case CertRC::Secret:
            continue;
          case CertRC::Ok:
            break;
        }

        const std::string fpr = fingerprintOf( key.get() );
        if ( fpr.empty() ) {
          WAR << "Ignoring key without fingerprint." << endl;
          continue;
        }
        const std::string fprLower = str::toLower( fpr );

        const Pathname path = _keyring / (fprLower + ".key");
        auto existing = readFile( path );
        if ( existing && not existing->empty() ) {
          // merge with the stored version of the same key
          uint8_t * merged = nullptr;
          size_t mergedLen = 0;
          if ( pgprPubkeyMerge( reinterpret_cast<const uint8_t *>( existing->data() ), existing->size(),
                                reinterpret_cast<const uint8_t *>( cert.data() ), cert.size(),
                                &merged, &mergedLen, 0 ) != PGPR_OK ) {
            ERR << "Failed to merge key " << fpr << " with the stored version." << endl;
            clean_r = false;
            continue;
          }
          ByteArray mergedCert;
          mergedCert.insert( mergedCert.end(), merged, merged + mergedLen );
          ::free( merged );
          if ( mergedCert.empty() || not parseCert( mergedCert ) ) {
            ERR << "Merged key " << fpr << " does not parse; keeping stored version." << endl;
            clean_r = false;
            continue;
          }
          cert = std::move( mergedCert );
          key = parseCert( cert );	// metadata from the merged cert
          // the merge may have added superseded self-signatures
          if ( not canonicalizeCert( cert, key ) ) {
            ERR << "Failed to canonicalise merged key " << fpr << "." << endl;
            clean_r = false;
            continue;
          }
        }

        if ( not writeBlob( fprLower, cert ) ) {
          clean_r = false;
          continue;
        }
        ++stored;
      }
      return stored;
    }

    bool KeyManagerPgpr::importKey( const Pathname & keyfile_r )
    {
      if ( not PathInfo( keyfile_r ).isExist() ) {
        ERR << "Keyfile '" << keyfile_r << "' does not exist.";
        return false;
      }
      auto data = readFile( keyfile_r );
      if ( not data ) {
        ERR << "Error importing key: failed to read '" << keyfile_r << "'." << endl;
        return false;
      }
      return importKey( *data );
    }

    bool KeyManagerPgpr::importKey( const ByteArray & keydata_r )
    {
      if ( keydata_r.empty() )
        return true;	// nothing to do; gpgme parity (import of empty data succeeds)

      const bool armored = memmem( keydata_r.data(), keydata_r.size(), "-----BEGIN PGP", 14 ) != nullptr;
      std::optional<ByteArray> unwrapped;
      const uint8_t * buf = reinterpret_cast<const uint8_t *>( keydata_r.data() );
      size_t len = keydata_r.size();

      if ( armored ) {
        // the armor API takes NUL terminated strings
        const std::string text( keydata_r.begin(), keydata_r.end() );
        uint8_t * pkts = nullptr;
        size_t pktsLen = 0;
        const pgprRC rc = pgprArmorUnwrapAll( "PUBLIC KEY BLOCK", text.c_str(), &pkts, &pktsLen );
        if ( rc != PGPR_OK or not pkts ) {
          ::free( pkts );
          ERR << "Error importing key: " << pgprErrorStr( rc )
              << " (no armored public key block found)" << endl;
          return false;
        }
        ByteArray & stream = unwrapped.emplace();
        stream.insert( stream.end(), reinterpret_cast<const char *>( pkts ), reinterpret_cast<const char *>( pkts + pktsLen ) );
        ::free( pkts );
        buf = reinterpret_cast<const uint8_t *>( stream.data() );
        len = stream.size();
      }

      bool clean = true;
      const size_t stored = importCertStream( buf, len, clean );

      // Work around bsc#1127220 [libgpgme] no error upon incomplete import:
      // a non-empty input which yields no key at all must fail, otherwise
      // RpmDb reports the missing keys as 'probably v3'.
      if ( stored == 0 ) {
        ERR << "Error importing key: No keys considered (bsc#1127220)." << endl;
        return false;
      }
      return clean;
    }

    ///////////////////////////////////////////////////////////////////
    // list, export, delete
    ///////////////////////////////////////////////////////////////////

    std::list<PublicKeyData> KeyManagerPgpr::listKeys()
    {
      // Parse all blobs first: signature issuer names are looked up among
      // the primary keys of the whole keyring, as gpgme does.
      std::vector<std::pair<ByteArray, ItemPtr>> certs;
      std::map<std::string, std::string> uidOfKey;	// primary key id -> user id
      for ( const auto & blob : listBlobs() ) {
        auto cert = readFile( blob );
        if ( not cert or cert->empty() ) {
          WAR << "Cannot read keyring blob '" << blob << "'." << endl;
          continue;
        }
        ItemPtr key = parseCert( *cert );
        if ( not key ) {
          WAR << "Ignoring unparsable keyring blob '" << blob << "'." << endl;
          continue;
        }
        if ( const char * uid = pgprItemUserID( key.get() ) )
          uidOfKey[keyIdOf( key.get() )] = uid;
        certs.emplace_back( std::move( *cert ), std::move( key ) );
      }

      std::list<PublicKeyData> ret;
      for ( const auto & [certData, key] : certs ) {
        const ByteArray * cert = &certData;

        pgp::PublicKeyInit init;
        init.id          = keyIdOf( key.get() );
        init.fingerprint = fingerprintOf( key.get() );
        if ( const char * uid = pgprItemUserID( key.get() ) )
          init.name = uid;
        init.algoName    = algoNameOf( key.get() );
        // The date of the latest first user ID signature, like gpgme
        // reports it (see \ref createdFromFirstUid and the file header).
        const std::vector<pgp::SignatureInit> sigs { firstUidSignatures( *cert ) };
        init.created     = createdFromFirstUid( sigs, key.get() );
        init.expires     = Date( pgprItemExpirationTime( key.get() ) );
        // signatures(): like gpgme, all but the first signature on the first
        // user ID (see PublicKeyData::Impl::fromGpgmeKey); the issuer name is
        // known if the issuer is in this keyring.
        for ( size_t i = 1; i < sigs.size(); ++i ) {
          if ( sigs[i].id.empty() )
            continue;
          pgp::SignatureInit sig { sigs[i] };
          if ( auto it = uidOfKey.find( sig.id ); it != uidOfKey.end() )
            sig.name = it->second;
          init.signatures.push_back( std::move( sig ) );
        }

        pgprItem * subs = nullptr;
        int nSubs = 0;
        if ( pgprPubkeyParseSubkeys( reinterpret_cast<const uint8_t *>( cert->data() ), cert->size(),
                                     key.get(), &subs, &nSubs ) == PGPR_OK ) {
          for ( int i = 0; i < nSubs; ++i ) {
            if ( not subs[i] )
              continue;
            pgp::SubkeyInit sub;
            sub.id      = keyIdOf( subs[i] );
            sub.created = Date( pgprItemCreationTime( subs[i] ) );
            sub.expires = Date( pgprItemExpirationTime( subs[i] ) );
            if ( not sub.id.empty() )
              init.subkeys.push_back( std::move( sub ) );
            pgprItemFree( subs[i] );
          }
          ::free( subs );
        }

        ret.push_back( PublicKeyData::fromPgprKeyData( init ) );
      }
      return ret;
    }

    namespace
    {
      /** Armor \a cert_r into \a keydata_r. */
      bool armorCert( const ByteArray & cert_r, const std::string & what_r, ByteArray & keydata_r )
      {
        char * armored = nullptr;
        if ( pgprArmorWrap( "PUBLIC KEY BLOCK", nullptr,
                            reinterpret_cast<const uint8_t *>( cert_r.data() ), cert_r.size(),
                            &armored ) != PGPR_OK
             or not armored ) {
          ERR << "Error exporting key " << what_r << endl;
          return false;
        }
        keydata_r.assign( armored, armored + strlen( armored ) );
        ::free( armored );
        return true;
      }
    } // namespace

    bool KeyManagerPgpr::exportKey( const std::string & id_r, ByteArray & keydata_r )
    {
      // gpgme parity: exact (case sensitive) match on the 16 char primary key id
      for ( const auto & blob : listBlobs() ) {
        auto cert = readFile( blob );
        if ( not cert or cert->empty() )
          continue;
        ItemPtr key = parseCert( *cert );
        if ( not key or keyIdOf( key.get() ) != id_r )
          continue;
        return armorCert( *cert, id_r, keydata_r );
      }
      WAR << "Key " << id_r << " not found" << endl;
      return false;
    }

    bool KeyManagerPgpr::exportKeyByFpr( const std::string & fpr_r, ByteArray & keydata_r )
    {
      // gpgme parity: case insensitive exact comparison, no suffix matching
      for ( const auto & blob : listBlobs() ) {
        auto cert = readFile( blob );
        if ( not cert or cert->empty() )
          continue;
        ItemPtr key = parseCert( *cert );
        if ( not key )
          continue;
        const std::string fpr = fingerprintOf( key.get() );
        if ( fpr.empty() or str::compareCI( fpr_r, fpr ) != 0 )
          continue;
        return armorCert( *cert, fpr_r, keydata_r );
      }
      WAR << "Key with fingerprint " << fpr_r << " not found" << endl;
      return false;
    }

    bool KeyManagerPgpr::deleteKey( const std::string & id_r )
    {
      // gpgme parity: exact (case sensitive) match on the 16 char primary key id
      for ( const auto & blob : listBlobs() ) {
        auto cert = readFile( blob );
        if ( not cert or cert->empty() )
          continue;
        ItemPtr key = parseCert( *cert );
        if ( not key or keyIdOf( key.get() ) != id_r )
          continue;
        if ( filesystem::unlink( blob ) != 0 ) {
          ERR << "Error deleting key: failed to remove '" << blob << "'." << endl;
          return false;
        }
        if ( not touchStore() )
          WAR << "Failed to update the keyring store manifest." << endl;
        return true;
      }
      WAR << "Key: '" << id_r << "' not found." << endl;
      return false;
    }

    ///////////////////////////////////////////////////////////////////
    // signatures and verification
    ///////////////////////////////////////////////////////////////////

    std::vector<ItemPtr> KeyManagerPgpr::collectSignatures( const uint8_t * data, size_t len )
    {
      std::vector<ItemPtr> ret;
      if ( not len )
        return ret;

      std::optional<ByteArray> unwrapped;
      if ( memmem( data, len, "-----BEGIN PGP", 14 ) ) {
        // gpg treats a cleartext signed document ("-----BEGIN PGP SIGNED
        // MESSAGE") as a message, not as a detached signature: for detached
        // verification it reports no signature at all ("not a detached
        // signature"), even though the armor block carries one.
        if ( memmem( data, len, "-----BEGIN PGP SIGNED MESSAGE", 29 ) )
          return ret;
        // the armor API takes NUL terminated strings
        const std::string text( reinterpret_cast<const char *>( data ), len );
        uint8_t * pkts = nullptr;
        size_t pktsLen = 0;
        if ( pgprArmorUnwrapAll( "SIGNATURE", text.c_str(), &pkts, &pktsLen ) != PGPR_OK
             or not pkts ) {
          ::free( pkts );
          return ret;
        }
        ByteArray & stream = unwrapped.emplace();
        stream.insert( stream.end(), reinterpret_cast<const char *>( pkts ), reinterpret_cast<const char *>( pkts + pktsLen ) );
        ::free( pkts );
        data = stream.empty() ? nullptr : reinterpret_cast<const uint8_t *>( stream.data() );
        len  = stream.size();
      }

      // Walk the packet stream, collecting the signature packets. Parsing
      // stops at the first packet which does not frame (gpg refuses such
      // input as "not a detached signature"; notably an embedded signature
      // inside a signed message document must not be reported). Garbage
      // before the first packet is tolerated: signature blobs from rpm carry
      // an 8 or 16 byte prefix in front of the OpenPGP packet.
      size_t off = 0;
      bool started = false;
      while ( off < len ) {
        int tag = 0;
        size_t pktlen = 0;
        if ( framePkt( data + off, len - off, tag, pktlen ) ) {
          started = true;
          if ( tag == PKT_SIGNATURE ) {
            pgprItem raw = nullptr;
            if ( pgprSignatureParse( data + off, pktlen, &raw, nullptr ) == PGPR_OK and raw )
              ret.emplace_back( raw );
          }
          off += pktlen;
          continue;
        }
        if ( started )
          break;
        ++off;
      }
      return ret;
    }

    std::list<std::string> KeyManagerPgpr::readSignatureFingerprints( const Pathname & signature_r )
    {
      if ( not PathInfo( signature_r ).isExist() )
        return std::list<std::string>();

      auto data = readFile( signature_r );
      if ( not data )
        return std::list<std::string>();

      std::list<std::string> ret;
      for ( const auto & sig : collectSignatures( reinterpret_cast<const uint8_t *>( data->data() ), data->size() ) ) {
        std::string id = signatureIdOf( sig.get() );
        if ( not id.empty() )
          ret.push_back( std::move( id ) );
      }
      return ret;
    }

    std::list<std::string> KeyManagerPgpr::readSignatureFingerprints( const ByteArray & keydata_r )
    {
      std::list<std::string> ret;
      for ( const auto & sig : collectSignatures( reinterpret_cast<const uint8_t *>( keydata_r.data() ), keydata_r.size() ) ) {
        std::string id = signatureIdOf( sig.get() );
        if ( not id.empty() )
          ret.push_back( std::move( id ) );
      }
      return ret;
    }

    namespace
    {
      /** Verify \a file_r over \a sig with ring key \a key. */
      pgprRC verifySigWithKey( pgprItem key, pgprItem sig, const Pathname & file_r )
      {
        pgprDigCtx ctx = nullptr;
        if ( pgprDigestInit( pgprItemHashAlgo( sig ), &ctx ) != PGPR_OK )
          return PGPR_ERROR_INTERNAL;

        // pgprDigestFinal closes the context in any case; the guard makes
        // sure early errors do not leak the handle.
        struct DigGuard
        {
          pgprDigCtx ctx;
          bool armed = true;
          ~DigGuard() { if ( armed ) pgprDigestFinal( ctx, nullptr, nullptr ); }
        } guard { ctx, true };

        // v4 signatures have no header (hashed before the data), v3 have no
        // trailer; both come back as 0 length (possibly with a null pointer).
        size_t hlen = 0, tlen = 0;
        const uint8_t * header = pgprItemHashHeader( sig, &hlen );
        if ( header && hlen && pgprDigestUpdate( ctx, header, hlen ) != PGPR_OK )
          return PGPR_ERROR_INTERNAL;

        FILEPtr file( fopen( file_r.c_str(), "rb" ), fclose );
        if ( not file )
          return PGPR_ERROR_INTERNAL;
        char buf[65536];
        size_t n = 0;
        while ( ( n = fread( buf, 1, sizeof(buf), file.get() ) ) > 0 ) {
          if ( pgprDigestUpdate( ctx, buf, n ) != PGPR_OK )
            return PGPR_ERROR_INTERNAL;
        }

        const uint8_t * trailer = pgprItemHashTrailer( sig, &tlen );
        if ( trailer && tlen && pgprDigestUpdate( ctx, trailer, tlen ) != PGPR_OK )
          return PGPR_ERROR_INTERNAL;

        void * hash = nullptr;
        size_t hashLen = 0;
        const pgprRC rc = pgprDigestFinal( ctx, &hash, &hashLen );
        guard.armed = false;
        if ( rc != PGPR_OK )
          return rc;
        struct HashFree { void operator()( void * p ) const { ::free( p ); } };
        const std::unique_ptr<void, HashFree> hashGuard( hash );

        return pgprVerifySignature( key, sig, reinterpret_cast<const uint8_t *>( hash ), hashLen, nullptr );
      }

      /** Find the key item (primary or subkey) which created \a sig among the
       * certificates stored in \a blobs_r (R3: libpgpr does not resolve the
       * signing subkey itself; subkey items outlive the parent). */
      ItemPtr findSigner( const std::vector<Pathname> & blobs_r, const uint8_t * signerId )
      {
        if ( not signerId )
          return nullptr;
        for ( const auto & blob : blobs_r ) {
          auto cert = readFile( blob );
          if ( not cert or cert->empty() )
            continue;
          ItemPtr key = parseCert( *cert );
          if ( not key )
            continue;
          if ( const uint8_t * id = pgprItemKeyID( key.get() ) ) {
            if ( memcmp( id, signerId, 8 ) == 0 )
              return key;
          }
          pgprItem * subs = nullptr;
          int nSubs = 0;
          if ( pgprPubkeyParseSubkeys( reinterpret_cast<const uint8_t *>( cert->data() ), cert->size(),
                                       key.get(), &subs, &nSubs ) == PGPR_OK ) {
            for ( int i = 0; i < nSubs; ++i ) {
              const uint8_t * id = subs[i] ? pgprItemKeyID( subs[i] ) : nullptr;
              if ( id and memcmp( id, signerId, 8 ) == 0 ) {
                ItemPtr ret( subs[i] );
                for ( int j = 0; j < nSubs; ++j )
                  if ( j != i and subs[j] )
                    pgprItemFree( subs[j] );
                ::free( subs );
                return ret;
              }
            }
            for ( int i = 0; i < nSubs; ++i )
              if ( subs[i] )
                pgprItemFree( subs[i] );
            ::free( subs );
          }
        }
        return nullptr;
      }
    } // namespace

    bool KeyManagerPgpr::verify( const Pathname & file_r, const Pathname & signature_r )
    {
      if ( not PathInfo( signature_r ).isExist() )
        return false;
      auto sigData = readFile( signature_r );
      if ( not sigData )
        return false;

      const auto blobs = listBlobs();
      bool foundGood = false;
      bool foundBad  = false;

      for ( const auto & sig : collectSignatures( reinterpret_cast<const uint8_t *>( sigData->data() ), sigData->size() ) ) {
        // bsc#1180721 parity: signatures of unknown keys neither pass nor
        // fail; one bad signature fails the file even if others are good.
        if ( pgprItemHashAlgo( sig.get() ) == HASHALGO_MD5 ) {
          // gpg rejects MD5 with "Invalid digest algorithm"
          WAR << "Failed signature check (MD5 is not accepted): " << file_r << endl;
          foundBad = true;
          continue;
        }

        ItemPtr key = findSigner( blobs, pgprItemKeyID( sig.get() ) );
        if ( not key ) {
          WAR << "Legacy: Ignore unknown key: " << file_r << endl;
          continue;
        }

        const pgprRC rc = verifySigWithKey( key.get(), sig.get(), file_r );
        if ( rc == PGPR_OK ) {
          foundGood = true;
        } else if ( rc == PGPR_ERROR_KEY_EXPIRED ) {
          // for now treat expired keys as good signature
          foundGood = true;
          WAR << "Accept good signature from expired key: " << file_r << " " << pgprErrorStr( rc ) << endl;
        } else {
          WAR << "Failed signature check: " << file_r << " " << pgprErrorStr( rc ) << endl;
          foundBad = true;
        }
      }
      return foundGood and not foundBad;
    }

    BackendPtr createPgprBackend( const Pathname & keyring_r, bool /*openpgp_r*/ )
    {
      return std::make_shared<KeyManagerPgpr>( keyring_r );
    }

    ///////////////////////////////////////////////////////////////
  } // namespace pgp
  ///////////////////////////////////////////////////////////////////
} // namespace zypp
///////////////////////////////////////////////////////////////////
