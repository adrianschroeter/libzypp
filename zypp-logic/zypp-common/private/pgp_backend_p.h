/*---------------------------------------------------------------------\
|                          ____ _   __ __ ___                          |
|                         |__  / \ / / . \ . \                         |
|                           / / \ V /|  _/  _/                         |
|                          / /__ | | | | | |                           |
|                         /_____||_| |_| |_|                           |
|                                                                      |
\---------------------------------------------------------------------*/
/** \file	zypp-common/private/pgp_backend_p.h
 *
*/
#ifndef ZYPP_PRIVATE_PGP_BACKEND_P_H
#define ZYPP_PRIVATE_PGP_BACKEND_P_H

#include <list>
#include <memory>
#include <string>
#include <vector>

#include <zypp-core/Date.h>
#include <zypp-core/Pathname.h>
#include <zypp-core/ByteArray.h>

#include "zypp-common/KeyManager.h"
#include "zypp-common/PublicKey.h"

///////////////////////////////////////////////////////////////////
namespace zypp
{ /////////////////////////////////////////////////////////////////

  namespace pgp
  { ///////////////////////////////////////////////////////////////
    /** \short Interface of the OpenPGP backends used by KeyManagerCtx.
     *
     * One backend instance is the volatile OpenPGP context bound to a
     * keyring (gpgme: a gpgme_ctx_t, libpgpr: its own keyring reader).
     * All methods mirror the KeyManagerCtx API; the context adds the
     * backend independent parts (temp. homedir management, stream
     * handling and the bsc#1140670 keyfile workaround).
    **/
    class Backend;
    using BackendPtr = std::shared_ptr<Backend>;

    class Backend
    {
    public:
      Backend() = default;
      virtual ~Backend() = default;

      Backend( const Backend & ) = delete;
      Backend & operator=( const Backend & ) = delete;

      /** Home directory (keyring location) of the context, may be empty. */
      virtual Pathname homedir() const = 0;

      /** Return all keys in the keyring. */
      virtual std::list<PublicKeyData> listKeys() = 0;

      /** Tries to verify \a file_r using \a signature_r. */
      virtual bool verify( const Pathname & file_r, const Pathname & signature_r ) = 0;

      /** Export the key with (long) id \a id_r, ascii armored. */
      virtual bool exportKey( const std::string & id_r, ByteArray & keydata_r ) = 0;

      /** Export the key with fingerprint \a fpr_r, ascii armored. */
      virtual bool exportKeyByFpr( const std::string & fpr_r, ByteArray & keydata_r ) = 0;

      /** Import the key(s) stored in \a keyfile_r into the keyring. */
      virtual bool importKey( const Pathname & keyfile_r ) = 0;

      /** Import the key(s) in \a keydata_r into the keyring. */
      virtual bool importKey( const ByteArray & keydata_r ) = 0;

      /** Delete the key with (long) id \a id_r from the keyring. */
      virtual bool deleteKey( const std::string & id_r ) = 0;

      /** Return all signature ids found in \a signature_r. */
      virtual std::list<std::string> readSignatureFingerprints( const Pathname & signature_r ) = 0;

      /** Return all signature ids found in \a keydata_r. */
      virtual std::list<std::string> readSignatureFingerprints( const ByteArray & keydata_r ) = 0;
    };

    /** Return the name of the engine config file kept when a volatile
     * keyring is cleared (it disables the gpg agent autostart). */
    const std::string & gpgconfName();

    /** Return the name of the libpgpr store manifest file (it is rewritten
     * whenever the store changes and watched for keyring data cache
     * invalidation, \ref CachedPublicKeyData). */
    const std::string & storeManifestName();

    /** Return the paths to watch to learn about keyring store changes.
     * The engines have no shared store layout, each contributes the files
     * it rewrites on changes. */
    std::vector<Pathname> backendWatchFiles( const Pathname & keyring_r );

    /** Create a backend for the default protocol and keyring. */
    BackendPtr backendCreate();

    /** Create a backend for the OpenPGP protocol and keyring \a keyring_r.
     * If \a keyring_r is empty, the default keyring of the engine is used.
    **/
    BackendPtr backendCreateForOpenPGP( const Pathname & keyring_r );

    // backend implementations, selected by backendCreate*() according to
    // the WITH_PGP_BACKEND build configuration

#ifdef ZYPP_HAVE_PGP_GPGME
    /** Create the gpgme backend; with \a openpgp_r create and configure a
     * gpgme context for OpenPGP on keyring \a keyring_r. */
    BackendPtr createGpgmeBackend( const Pathname & keyring_r, bool openpgp_r );
#endif

#ifdef ZYPP_HAVE_PGP_PGPR
    /** Create the libpgpr backend. */
    BackendPtr createPgprBackend( const Pathname & keyring_r, bool openpgp_r );

    /** Plain data aggregate the libpgpr backend collects while parsing a
     * certificate; used to build a \ref PublicKeyData via the private
     * PublicKeyData::fromPgprKeyData factory.
    **/
    struct SubkeyInit
    {
      std::string id;
      Date        created;
      Date        expires;
    };

    /** A key signature (\ref PublicKeySignatureData). */
    struct SignatureInit
    {
      std::string id;       ///< issuer key id (16 hex chars)
      std::string name;     ///< issuer user id, if the issuer is in the keyring
      Date        created;
      Date        expires;  ///< signature expiry, \c Date() if none
    };

    struct PublicKeyInit
    {
      std::string   id;
      std::string   name;
      std::string   fingerprint;
      std::string   algoName;
      Date          created;
      Date          expires;
      std::vector<SubkeyInit> subkeys;
      std::vector<SignatureInit> signatures;
    };
#endif

    ///////////////////////////////////////////////////////////////
  } // namespace pgp
  ///////////////////////////////////////////////////////////////////
} // namespace zypp
///////////////////////////////////////////////////////////////////
#endif // ZYPP_PRIVATE_PGP_BACKEND_P_H
