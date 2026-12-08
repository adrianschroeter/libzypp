/*---------------------------------------------------------------------\
|                          ____ _   __ __ ___                          |
|                         |__  / \ / / . \ . \                         |
|                           / / \ V /|  _/  _/                         |
|                          / /__ | | | | | |                           |
|                         /_____||_| |_| |_|                           |
|                                                                      |
\---------------------------------------------------------------------*/
/** \file	zypp-common/KeyManagerGpgme.cc
 *
 *  The gpgme implementation of the pgp::Backend interface.
*/
#include <iostream>
#include <fstream>

#include "KeyManager.h"
#include "KeyRingException.h"
#include "PublicKey.h"

#include "private/pgp_backend_p.h"

#include <zypp-core/fs/PathInfo.h>
#include <zypp-core/base/LogTools.h>
#include <zypp-core/base/String.h>
#include <zypp-core/AutoDispose.h>

#include <boost/thread/once.hpp>
#include <boost/interprocess/smart_ptr/scoped_ptr.hpp>
#include <gpgme.h>

#include <stdio.h>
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
      // @TODO [threading]
      // make sure to call the init code of gpgme only once
      // this might need to be moved to a different location when
      // threads are introduced into libzypp
      boost::once_flag gpgme_init_once = BOOST_ONCE_INIT;

      void initGpgme ()
      {
        const char *version = gpgme_check_version(NULL);
        if ( version )
        {
          MIL << "Initialized libgpgme version: " << version << endl;
        }
        else
        {
          MIL << "Initialized libgpgme with unknown version" << endl;
        }
      }

      //using boost::interprocess pointer because it allows a custom deleter
      using GpgmeDataPtr = boost::interprocess::scoped_ptr<gpgme_data, boost::function<void (gpgme_data_t)>>;
      using GpgmeKeyPtr = boost::interprocess::scoped_ptr<_gpgme_key, boost::function<void (gpgme_key_t)>>;
      using FILEPtr = boost::interprocess::scoped_ptr<FILE, boost::function<int (FILE *)>>;

      struct GpgmeErr
      {
        GpgmeErr( gpgme_error_t err_r = GPG_ERR_NO_ERROR )
        : _err( err_r )
        {}
        operator gpgme_error_t() const { return _err; }
      private:
        gpgme_error_t _err;
      };

      std::ostream & operator<<( std::ostream & str, const GpgmeErr & obj )
      { return str << "<" << gpgme_strsource(obj) << "> " << gpgme_strerror(obj); }

      /** Find the key whose primary key has the (long) key \a id. Different keys may have the same id. */
      bool findKeyById( gpgme_ctx_t ctx, const std::string & id, GpgmeKeyPtr & foundKey )
      {
        GpgmeErr err = GPG_ERR_NO_ERROR;

        gpgme_key_t key = nullptr;
        gpgme_op_keylist_start( ctx, NULL, 0 );
        while ( !( err = gpgme_op_keylist_next( ctx, &key ) ) ) {
          if ( key->subkeys && id == str::asString( key->subkeys->keyid ) ) {
            GpgmeKeyPtr( key, gpgme_key_release ).swap( foundKey );
            break;
          }
          gpgme_key_release( key );
        }
        gpgme_op_keylist_end( ctx );

        return foundKey.get() != nullptr;
      }

      /** Find the key whose primary key has the fingerprint \a fpr (compared case-insensitively). */
      bool findKeyByFpr( gpgme_ctx_t ctx, const std::string & fpr, GpgmeKeyPtr & foundKey )
      {
        GpgmeErr err = GPG_ERR_NO_ERROR;

        gpgme_key_t key = nullptr;
        gpgme_op_keylist_start( ctx, NULL, 0 );
        while ( !( err = gpgme_op_keylist_next( ctx, &key ) ) ) {
          if ( key->subkeys && key->subkeys->fpr && str::compareCI( fpr, key->subkeys->fpr ) == 0 ) {
            GpgmeKeyPtr( key, gpgme_key_release ).swap( foundKey );
            break;
          }
          gpgme_key_release( key );
        }
        gpgme_op_keylist_end( ctx );

        return foundKey.get() != nullptr;
      }

      /** Export \a foundKey, ascii armored. */
      bool exportFoundKey( gpgme_ctx_t ctx, const GpgmeKeyPtr & foundKey, ByteArray & keydata )
      {
        gpgme_key_t keyarray[2];
        keyarray[0] = foundKey.get();
        keyarray[1] = NULL;

        GpgmeDataPtr out( nullptr, gpgme_data_release );
        GpgmeErr err = gpgme_data_new( &out.get() );
        if ( err ) {
          ERR << err << endl;
          return false;
        }

        // bsc#1179222: Remove outdated self signatures when exporting the key.
        // The keyring does not order the signatures when multiple versions of the
        // same key are imported. Rpm however uses the 1st to compute the -release
        // of the gpg-pubkey. So we export only the latest to get a proper-release.
        gpgme_set_armor( ctx, 1 );
        err = gpgme_op_export_keys( ctx, keyarray, GPGME_EXPORT_MODE_MINIMAL, out.get() );
        if ( err ) {
          ERR << "Error exporting key: "<< err << endl;
          return false;
        }

        int ret = gpgme_data_seek( out.get(), 0, SEEK_SET );
        if ( ret ) {
          ERR << "Unable to seek in exported key data" << endl;
          return false;
        }

        keydata.clear();

        const int bufsize = 512;
        char buf[bufsize];
        while ( ( ret = gpgme_data_read( out.get(), buf, bufsize ) ) > 0 ) {
          keydata.insert( keydata.end(), buf, buf + ret );
        }

        if ( ret < 0 ) {
          ERR << "Unable to read exported key data" << endl;
          return false;
        }

        return true;
      }

      bool exportKeyData( gpgme_ctx_t ctx, const std::string & id, ByteArray & keydata )
      {
        GpgmeKeyPtr foundKey( nullptr, gpgme_key_release );
        if ( ! findKeyById( ctx, id, foundKey ) ) {
          WAR << "Key " << id << "not found" << endl;
          return false;
        }
        return exportFoundKey( ctx, foundKey, keydata );
      }

      bool exportKeyDataByFpr( gpgme_ctx_t ctx, const std::string & fpr, ByteArray & keydata )
      {
        GpgmeKeyPtr foundKey( nullptr, gpgme_key_release );
        if ( ! findKeyByFpr( ctx, fpr, foundKey ) ) {
          WAR << "Key with fingerprint " << fpr << " not found" << endl;
          return false;
        }
        return exportFoundKey( ctx, foundKey, keydata );
      }

      /** relates: gpgme_import_result_t Stream output. */
      [[maybe_unused]] std::ostream & operator<<( std::ostream & str, const _gpgme_op_import_result & obj )
      {
        str << "gpgme_op_import_result {" << endl;
        str << "  "  << obj.considered		<< " The total number of considered keys." << endl;
        str << "  "  << obj.no_user_id		<< " The number of keys without user ID." << endl;
        str << "  "  << obj.imported		<< " The total number of imported keys." << endl;
        str << "  "  << obj.imported_rsa		<< " imported RSA keys." << endl;
        str << "  "  << obj.unchanged		<< " unchanged keys." << endl;
        str << "  "  << obj.new_user_ids		<< " new user IDs." << endl;
        str << "  "  << obj.new_sub_keys	<< " new sub keys." << endl;
        str << "  "  << obj.new_signatures	<< " new signatures." << endl;
        str << "  "  << obj.new_revocations	<< " new revocations." << endl;
        str << "  "  << obj.secret_read		<< " secret keys read." << endl;
        str << "  "  << obj.secret_imported	<< " imported secret keys." << endl;
        str << "  "  << obj.secret_unchanged	<< " unchanged secret keys." << endl;
        str << "  "  << obj.not_imported		<< " keys not imported." << endl;
        for ( gpgme_import_status_t p = obj.imports; p; p = p->next )
        {
          str << "  - "  << p->fpr << ": " << p->result << endl;
        }
        // In V.1.11: str << "  "  << obj.skipped_v3_keys	<< " skipped v3 keys." << endl;
        return str << "}";
      }

      [[maybe_unused]] std::ostream & operator<<( std::ostream & str, const gpgme_sigsum_t & obj )
      {
        str << ((int)obj&(int)0xffff) << ":";
#define OSC(V) if ( V & (unsigned)obj ) str << " " << #V;
        OSC(GPGME_SIGSUM_VALID       );
        OSC(GPGME_SIGSUM_GREEN       );
        OSC(GPGME_SIGSUM_RED         );
        OSC(GPGME_SIGSUM_KEY_REVOKED );
        OSC(GPGME_SIGSUM_KEY_EXPIRED );
        OSC(GPGME_SIGSUM_SIG_EXPIRED );
        OSC(GPGME_SIGSUM_KEY_MISSING );
        OSC(GPGME_SIGSUM_CRL_MISSING );
        OSC(GPGME_SIGSUM_CRL_TOO_OLD );
        OSC(GPGME_SIGSUM_BAD_POLICY  );
        OSC(GPGME_SIGSUM_SYS_ERROR   );
        OSC(GPGME_SIGSUM_TOFU_CONFLICT);
#undef OSC
        return str;
      }

      [[maybe_unused]] std::ostream & operator<<( std::ostream & str, const gpgme_signature_t & obj )
      {
        str << "gpgme_signature_t " << (void *)obj << " {" << endl;
        str << "  next:            " << (void *)obj->next << endl;
        str << "  summary:         " << obj->summary << endl;
        str << "  fpr:             " << obj->fpr << endl;
        str << "  status:          " << obj->status << " " << GpgmeErr(obj->status) << endl;
        str << "  timestamp:       " << obj->timestamp << endl;
        str << "  exp_timestamp:   " << obj->exp_timestamp << endl;
        str << "  wrong_key_usage: " << obj->wrong_key_usage << endl;
        str << "  pka_trust:       " << obj->pka_trust << endl;
        str << "  chain_model:     " << obj->chain_model << endl;
        str << "  is_de_vs:        " << obj->is_de_vs << endl;
        str << "  validity:        " << obj->validity << endl;
        str << "  validity_reason: " << obj->validity_reason << " " << GpgmeErr(obj->validity_reason) << endl;
        str << "  pubkey_algo:     " << obj->pubkey_algo << endl;
        str << "  hash_algo:       " << obj->hash_algo << endl;
        str << "  pka_address:     " << (obj->pka_address ? obj->pka_address : "") << endl;
        return str;
      }

    } // namespace
    ///////////////////////////////////////////////////////////////////

    struct GpgmeException : public KeyRingException
    {
      GpgmeException( const std::string & in_r, const GpgmeErr & err_r )
      : KeyRingException( str::Format( "libgpgme error in '%1%': %2%" ) % in_r % err_r )
      {}
    };

    ///////////////////////////////////////////////////////////////////
    /// \class KeyManagerGpgme
    /// \brief The gpgme implementation of pgp::Backend.
    ///////////////////////////////////////////////////////////////////
    class KeyManagerGpgme : public Backend
    {
    public:
      /** A context using the gpgme defaults (protocol and keyring not set). */
      KeyManagerGpgme();

      /** A context for the OpenPGP protocol using keyring \a keyring_r.
       * An empty \a keyring_r lets gpgme use its default keyring. */
      explicit KeyManagerGpgme( const Pathname & keyring_r );

      ~KeyManagerGpgme() override;

      Pathname homedir() const override;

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
      template< typename Callback >
      bool importKeyData( GpgmeDataPtr &data, Callback &&calcDataSize );

      /** Return all fingerprints found in \a signature_r and optionally verify the \a file_r on the fly.
       *
       * If \a verify_r is not a \c nullptr, log verification errors and return
       * whether all signatures are good.
       */
      std::list<std::string> readSignaturesFprsOptVerify( const Pathname & signature_r, const Pathname & file_r = "/dev/null", bool * verify_r = nullptr );
      std::list<std::string> readSignaturesFprsOptVerify( const ByteArray& keyData_r, const Pathname & file_r = "/dev/null", bool * verify_r = nullptr );
      std::list<std::string> readSignaturesFprsOptVerify( GpgmeDataPtr &sigData, const Pathname & file_r = "/dev/null", bool * verify_r = nullptr );

      gpgme_ctx_t _ctx { nullptr };
    };

    KeyManagerGpgme::KeyManagerGpgme()
    {
      boost::call_once( gpgme_init_once, initGpgme );

      // create the context
      GpgmeErr err = gpgme_new( &_ctx );
      if ( err != GPG_ERR_NO_ERROR )
        ZYPP_THROW( GpgmeException( "gpgme_new", err ) );
    }

    KeyManagerGpgme::KeyManagerGpgme( const Pathname & keyring_r )
    : KeyManagerGpgme()
    {
      // use OpenPGP
      GpgmeErr err = gpgme_set_protocol( _ctx, GPGME_PROTOCOL_OpenPGP );
      if ( err != GPG_ERR_NO_ERROR )
        ZYPP_THROW( GpgmeException( "gpgme_set_protocol", err ) );

      if ( !keyring_r.empty() ) {
        // Prevent launching a gpg-agent; we don't need one.
        {
          PathInfo pi { keyring_r / gpgconfName() };
          if ( not pi.isExist() ) {
            std::ofstream file { pi.path().c_str() };
            file << "no-autostart" << std::endl;
          }
        }
        // get engine information to read current state
        gpgme_engine_info_t enginfo = gpgme_ctx_get_engine_info( _ctx );
        if ( !enginfo )
          ZYPP_THROW( GpgmeException( "gpgme_ctx_get_engine_info", err ) );

        err = gpgme_ctx_set_engine_info( _ctx, GPGME_PROTOCOL_OpenPGP, enginfo->file_name, keyring_r.c_str() );
        if ( err != GPG_ERR_NO_ERROR )
          ZYPP_THROW( GpgmeException( "gpgme_ctx_set_engine_info", err ) );
      }
    }

    KeyManagerGpgme::~KeyManagerGpgme()
    {
      if ( _ctx )
        gpgme_release( _ctx );
    }

    Pathname KeyManagerGpgme::homedir() const
    {
      Pathname ret;
      if ( gpgme_engine_info_t enginfo = gpgme_ctx_get_engine_info( _ctx ) )
        ret = enginfo->home_dir;
      return ret;
    }

    std::list<PublicKeyData> KeyManagerGpgme::listKeys()
    {
      std::list<PublicKeyData> ret;
      GpgmeErr err = GPG_ERR_NO_ERROR;

      // Reset gpgme_keylist_mode on return!
      AutoDispose<gpgme_keylist_mode_t> guard { gpgme_get_keylist_mode( _ctx ), bind( &gpgme_set_keylist_mode, _ctx, _1 ) };
      // Let listed keys include signatures (required if PublicKeyData are created from the key)
      if ( (err = gpgme_set_keylist_mode( _ctx, GPGME_KEYLIST_MODE_LOCAL | GPGME_KEYLIST_MODE_SIGS )) != GPG_ERR_NO_ERROR ) {
        ERR << "gpgme_set_keylist_mode: " << err << endl;
        return ret;
      }

      if ( (err = gpgme_op_keylist_start( _ctx, NULL, 0 )) != GPG_ERR_NO_ERROR ) {
        ERR << "gpgme_op_keylist_start: " << err << endl;
        return ret;
      }
      // Close list operation on return!
      AutoDispose<gpgme_ctx_t> guard2 { _ctx, &gpgme_op_keylist_end };

      AutoDispose<gpgme_key_t> key { nullptr, &gpgme_key_release };
      for ( ; gpgme_op_keylist_next( _ctx, &(*key) ) == GPG_ERR_NO_ERROR; key.getDispose()( key ) ) {
        PublicKeyData data { PublicKeyData::fromGpgmeKey( key ) };
        if ( data )
          ret.push_back( data );
      }

      return ret;
    }

    std::list<std::string> KeyManagerGpgme::readSignaturesFprsOptVerify( const Pathname & signature_r, const Pathname & file_r, bool * verify_r )
    {
      //lets be pessimistic
      if ( verify_r )
        *verify_r = false;

      if (!PathInfo( signature_r ).isExist())
        return std::list<std::string>();

      FILEPtr sigFile(fopen(signature_r.c_str(), "rb"), fclose);
      if (!sigFile) {
        ERR << "Unable to open signature file '" << signature_r << "'" <<endl;
        return std::list<std::string>();
      }

      GpgmeDataPtr sigData(nullptr, gpgme_data_release);
      GpgmeErr err = gpgme_data_new_from_stream (&sigData.get(), sigFile.get());
      if (err) {
        ERR << err << endl;
        return std::list<std::string>();
      }

      return readSignaturesFprsOptVerify( sigData, file_r, verify_r );
    }

    std::list<std::string> KeyManagerGpgme::readSignaturesFprsOptVerify( const ByteArray &keyData_r, const filesystem::Pathname &file_r, bool *verify_r )
    {
      //lets be pessimistic
      if ( verify_r )
        *verify_r = false;

      GpgmeDataPtr sigData(nullptr, gpgme_data_release);
      GpgmeErr err = gpgme_data_new_from_mem(&sigData.get(), keyData_r.data(), keyData_r.size(), 1 );
      if (err) {
        ERR << err << endl;
        return std::list<std::string>();
      }

      return readSignaturesFprsOptVerify( sigData, file_r, verify_r );
    }

    std::list<std::string> KeyManagerGpgme::readSignaturesFprsOptVerify(GpgmeDataPtr &sigData, const filesystem::Pathname &file_r, bool *verify_r)
    {
      //lets be pessimistic
      if ( verify_r )
        *verify_r = false;

      FILEPtr dataFile(fopen(file_r.c_str(), "rb"), fclose);
      if (!dataFile)
        return std::list<std::string>();

      GpgmeDataPtr fileData(nullptr, gpgme_data_release);
      GpgmeErr err = gpgme_data_new_from_stream (&fileData.get(), dataFile.get());
      if (err) {
        ERR << err << endl;
        return std::list<std::string>();
      }

      err = gpgme_op_verify(_ctx, sigData.get(), fileData.get(), NULL);
      if (err != GPG_ERR_NO_ERROR) {
        ERR << err << endl;
        return std::list<std::string>();
      }

      gpgme_verify_result_t res = gpgme_op_verify_result(_ctx);
      if (!res || !res->signatures) {
        ERR << "Unable to read signature fingerprints" <<endl;
        return std::list<std::string>();
      }

      bool foundBadSignature = false;
      bool foundGoodSignature = false;
      std::list<std::string> signatures;
      for ( gpgme_signature_t sig = res->signatures; sig; sig = sig->next ) {
        //DBG << "- " << sig << std::endl;
        if ( sig->fpr )
        {
          // bsc#1100427: With libgpgme11-1.11.0 and if a recent gpg version was used
          // to create the signature, the field may contain the full fingerprint, but
          // we're expected to return the ID.
          // [https://github.com/gpg/gpgme/commit/478d1650bbef84958ccce439fac982ef57b16cd0]
          std::string id( sig->fpr );
          if ( id.size() > 16 )
            id = id.substr( id.size()-16 );

          DBG << "Found signature with ID: " << id  << " in " << file_r << std::endl;
          signatures.push_back( std::move(id) );
        }

        if ( verify_r && sig->status != GPG_ERR_NO_ERROR ) {
          const auto status = gpgme_err_code(sig->status);

          // bsc#1180721: libgpgme started to return signatures of unknown keys, which breaks
          // our workflow when verifying files that have multiple signatures, including some that are
          // not in the trusted keyring. We should not fail if we have unknown or expired keys and at least a good one.
          // We will however keep the behaviour of failing if we find a bad signatures even if others are good.
          switch ( status ) {
            case GPG_ERR_KEY_EXPIRED:
              // for now treat expired keys as good signature
              foundGoodSignature = true;
              WAR << "Accept good signature from expired key: " << file_r << " " << GpgmeErr(sig->status) << endl;
              break;

            case GPG_ERR_NO_PUBKEY:
              WAR << "Legacy: Ignore unknown key: " << file_r << " " << GpgmeErr(sig->status) << endl;
              break;

            default:
              WAR << "Failed signature check: " << file_r << " " << GpgmeErr(sig->status) << endl;
              if ( !foundBadSignature )
                foundBadSignature = true;
              break;
          }
        } else {
          foundGoodSignature = true;
        }
      }

      if ( verify_r )
        *verify_r = (!foundBadSignature) && foundGoodSignature;
      return signatures;
    }

    bool KeyManagerGpgme::verify( const Pathname & file_r, const Pathname & signature_r )
    {
      bool verify = false;
      readSignaturesFprsOptVerify( signature_r, file_r, &verify );
      return verify;
    }

    bool KeyManagerGpgme::exportKey( const std::string & id_r, ByteArray & keydata_r )
    {
      return exportKeyData( _ctx, id_r, keydata_r );
    }

    bool KeyManagerGpgme::exportKeyByFpr( const std::string & fpr_r, ByteArray & keydata_r )
    {
      return exportKeyDataByFpr( _ctx, fpr_r, keydata_r );
    }

    bool KeyManagerGpgme::importKey( const Pathname & keyfile_r )
    {
      if ( !PathInfo( keyfile_r ).isExist() ) {
        ERR << "Keyfile '" << keyfile_r << "' does not exist.";
        return false;
      }

      GpgmeDataPtr data(nullptr, gpgme_data_release);
      GpgmeErr err;

      err = gpgme_data_new_from_file(&data.get(), keyfile_r.c_str(), 1);
      if (err) {
        ERR << "Error importing key: "<< err << endl;
        return false;
      }

      return importKeyData( data, [&](){ return PathInfo(keyfile_r).size(); } );
    }

    bool KeyManagerGpgme::importKey( const ByteArray & keydata_r )
    {
      GpgmeDataPtr data(nullptr, gpgme_data_release);
      GpgmeErr err;

      err = gpgme_data_new_from_mem( &data.get(), keydata_r.data(), keydata_r.size(), 1);
      if (err) {
        ERR << "Error importing key: "<< err << endl;
        return false;
      }

      return importKeyData( data, [&](){ return keydata_r.size(); } );
    }

    template<typename Callback>
    bool KeyManagerGpgme::importKeyData( GpgmeDataPtr &data, Callback &&calcDataSize )
    {
      GpgmeErr err;
      err = gpgme_op_import( _ctx, data.get() );
      if (err) {
        ERR << "Error importing key: "<< err << endl;
        return false;
      }

      // Work around bsc#1127220 [libgpgme] no error upon incomplete import due to signal received.
      // We need this error, otherwise RpmDb will report the missing keys as 'probably v3'.
      if ( gpgme_import_result_t res = gpgme_op_import_result(_ctx) )
      {
        if ( ! res->considered && std::forward<Callback>(calcDataSize)() )
        {
          DBG << *res << endl;
          ERR << "Error importing key: No keys considered (bsc#1127220, [libgpgme] signal received?)" << endl;
          return false;
        }
      }

      return (err == GPG_ERR_NO_ERROR);
    }

    bool KeyManagerGpgme::deleteKey( const std::string & id_r )
    {
      gpgme_key_t key = nullptr;
      GpgmeErr err = GPG_ERR_NO_ERROR;

      gpgme_op_keylist_start(_ctx, NULL, 0);

      while (!(err = gpgme_op_keylist_next(_ctx, &key))) {
        if (key->subkeys && id_r == str::asString(key->subkeys->keyid)) {
            err = gpgme_op_delete(_ctx, key, 0);

            gpgme_key_release(key);
            gpgme_op_keylist_end(_ctx);

            if (err) {
              ERR << "Error deleting key: "<< err << endl;
              return false;
            }
            return true;
        }
        gpgme_key_release(key);
      }

      gpgme_op_keylist_end(_ctx);
      WAR << "Key: '"<< id_r << "' not found." << endl;
      return false;
    }

    std::list<std::string> KeyManagerGpgme::readSignatureFingerprints( const Pathname & signature_r )
    { return readSignaturesFprsOptVerify( signature_r ); }

    std::list<std::string> KeyManagerGpgme::readSignatureFingerprints( const ByteArray & keydata_r )
    { return readSignaturesFprsOptVerify( keydata_r ); }

    BackendPtr createGpgmeBackend( const Pathname & keyring_r, bool openpgp_r )
    {
      if ( openpgp_r )
        return std::make_shared<KeyManagerGpgme>( keyring_r );
      return std::make_shared<KeyManagerGpgme>();
    }

    ///////////////////////////////////////////////////////////////
  } // namespace pgp
  ///////////////////////////////////////////////////////////////////
} // namespace zypp
///////////////////////////////////////////////////////////////////
