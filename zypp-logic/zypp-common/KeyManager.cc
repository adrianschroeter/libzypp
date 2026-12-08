/*---------------------------------------------------------------------\
|                          ____ _   __ __ ___                          |
|                         |__  / \ / / . \ . \                         |
|                           / / \ V /|  _/  _/                         |
|                          / /__ | | | | | |                           |
|                         /_____||_| |_| |_|                           |
|                                                                      |
\---------------------------------------------------------------------*/
/** \file	zypp/KeyManager.cc
 *
 *  Backend independent KeyManagerCtx implementation. The OpenPGP
 *  specific parts live in the pgp::Backend implementations
 *  (KeyManagerGpgme.cc, KeyManagerPgpr.cc).
*/
#include <cstdlib>
#include <iostream>
#include <optional>

#include "KeyManager.h"
#include "KeyRingException.h"

#include "private/pgp_backend_p.h"

#include <zypp-core/fs/PathInfo.h>
#include <zypp-core/base/LogTools.h>
#include <zypp-core/base/LogControl.h>
#include <zypp-core/fs/TmpPath.h>

#include <stdio.h>
using std::endl;

#undef  ZYPP_BASE_LOGGER_LOGGROUP
#define ZYPP_BASE_LOGGER_LOGGROUP "zypp::gpg"

///////////////////////////////////////////////////////////////////
namespace zypp
{ /////////////////////////////////////////////////////////////////

  ///////////////////////////////////////////////////////////////////
  /// \class KeyManagerCtx::Impl
  /// \brief KeyManagerCtx implementation.
  ///////////////////////////////////////////////////////////////////

  class KeyManagerCtx::Impl
  {
  public:
    Impl() = default;

    Impl(const Impl &) = delete;
    Impl(Impl &&) = delete;
    Impl &operator=(const Impl &) = delete;
    Impl &operator=(Impl &&) = delete;

    bool isVolatile() const
    { return _tmpDir.has_value(); }

    pgp::BackendPtr _backend;
    std::optional<filesystem::TmpDir> _tmpDir;	///< volatile contexts own their private temp homedir
  };

  ///////////////////////////////////////////////////////////////////
  // pgp backend factory
  ///////////////////////////////////////////////////////////////////

  namespace pgp
  { ///////////////////////////////////////////////////////////////

    const std::string & gpgconfName()
    {
      static const std::string name { "gpg.conf" };
      return name;
    }

    const std::string & storeManifestName()
    {
      static const std::string name { ".store" };
      return name;
    }

    namespace
    {
      enum class Engine { None, Gpgme, Pgpr };

      /** The engine used by this process.
       * With both backends compiled in (WITH_PGP_BACKEND=both) the
       * environment variable \c ZYPP_PGP_BACKEND=gpgme|pgpr selects the
       * engine, the default is gpgme. The choice is made once per process:
       * the engines use incompatible keyring directory layouts, so they
       * must never be mixed on the same keyring.
       */
      Engine activeEngine()
      {
        static const Engine engine = []() {
#if defined( ZYPP_HAVE_PGP_GPGME ) && defined( ZYPP_HAVE_PGP_PGPR )
          Engine ret = Engine::Gpgme;
          const char * env = ::getenv( "ZYPP_PGP_BACKEND" );
          const std::string val { env ? env : "" };
          if ( val == "pgpr" )
            ret = Engine::Pgpr;
          else if ( not val.empty() && val != "gpgme" )
            WAR << "Ignoring unknown ZYPP_PGP_BACKEND='" << val << "', using gpgme." << endl;
          MIL << "OpenPGP backend: " << ( ret == Engine::Pgpr ? "pgpr" : "gpgme" ) << endl;
          return ret;
#elif defined( ZYPP_HAVE_PGP_GPGME )
          return Engine::Gpgme;
#elif defined( ZYPP_HAVE_PGP_PGPR )
          return Engine::Pgpr;
#else
          return Engine::None;
#endif
        }();
        return engine;
      }

      BackendPtr createBackend( const Pathname & keyring_r, bool openpgp_r )
      {
        switch ( activeEngine() )
        {
#ifdef ZYPP_HAVE_PGP_GPGME
          case Engine::Gpgme:
            return createGpgmeBackend( keyring_r, openpgp_r );
#endif
#ifdef ZYPP_HAVE_PGP_PGPR
          case Engine::Pgpr:
            return createPgprBackend( keyring_r, openpgp_r );
#endif
          default:
            break;
        }
        ZYPP_THROW( KeyRingException( "No OpenPGP backend support compiled in." ) );
      }
    } // namespace

    std::vector<Pathname> backendWatchFiles( const Pathname & keyring_r )
    {
      std::vector<Pathname> ret;
      switch ( activeEngine() )
      {
        case Engine::Gpgme:
          // gpg rewrites pubring.kbx (since 2.1) or pubring.gpg on every change
          ret.push_back( keyring_r / "pubring.kbx" );
          ret.push_back( keyring_r / "pubring.gpg" );
          break;
        case Engine::Pgpr:
          // the libpgpr store keeps one blob per key; the manifest is rewritten
          // on every store change (KeyManagerPgpr.cc)
          ret.push_back( keyring_r / storeManifestName() );
          break;
        case Engine::None:
          break;
      }
      return ret;
    }

    BackendPtr backendCreate()
    { return createBackend( Pathname(), false ); }

    BackendPtr backendCreateForOpenPGP( const Pathname & keyring_r )
    { return createBackend( keyring_r, true ); }

    ///////////////////////////////////////////////////////////////
  } // namespace pgp
  ///////////////////////////////////////////////////////////////////

  KeyManagerCtx::KeyManagerCtx()
  : _pimpl( new Impl )
  {}

  KeyManagerCtx KeyManagerCtx::createForOpenPGP()
  {
    filesystem::TmpDir tmppath( zypp::myTmpDir(), "PublicKey." );
    if ( not tmppath )
      ZYPP_THROW( KeyRingException( "Failed to create temporary keyring directory." ) );

    KeyManagerCtx ret { createForOpenPGP( tmppath ) };
    ret._pimpl->_tmpDir = tmppath;
    return ret;
  }

  KeyManagerCtx KeyManagerCtx::createForOpenPGP( const Pathname & keyring_r )
  {
    // DBG << "createForOpenPGP(" << keyring_r << ")" << endl;

    KeyManagerCtx ret;
    ret._pimpl->_backend = pgp::backendCreateForOpenPGP( keyring_r );
#if 0
    DBG << "createForOpenPGP {" << endl;
    for ( const auto & key : ret.listKeys() ) {
      DBG << "  " << key << endl;
    }
    DBG << "}" << endl;
#endif
    return ret;
  }

  Pathname KeyManagerCtx::homedir() const
  {
    return _pimpl->_backend ? _pimpl->_backend->homedir() : Pathname();
  }

  std::list<PublicKeyData> KeyManagerCtx::listKeys()
  {
    return _pimpl->_backend->listKeys();
  }

  std::list<PublicKeyData> KeyManagerCtx::readKeyFromFile( const Pathname & keyfile_r )
  {
    // bsc#1140670: GPGME does not support reading keys from a keyfile using
    // gpgme_data_t and gpgme_op_keylist_from_data_start. Despite GPGME_KEYLIST_MODE_SIGS
    // the signatures are missing, but we need them to create proper PublicKeyData objects.
    // While this is not resolved, we read into a temp. keyring. Volatile contexts own
    // a private temp. homedir and can therefore clear and reuse their keyring without
    // affecting other contexts. Non-volatile contexts delegate to a volatile one.
    std::list<PublicKeyData> ret;

    if ( _pimpl->isVolatile() ) {
      // in a volatile context we can simply clear the keyring...
      base::LogControl::TmpLineWriter shutUp;     // be quiet
      filesystem::dirForEach( homedir(), []( const Pathname & dir, const char *const name ) {
        if ( name != pgp::gpgconfName() ) {
          filesystem::unlink( dir / name );
        }
        return true;
      } );
      if ( importKey( keyfile_r ) )
        ret = listKeys();
    } else {
      // read in a volatile context
      ret = createForOpenPGP().readKeyFromFile( keyfile_r );
    }

    return ret;
  }

  bool KeyManagerCtx::verify(const Pathname &file, const Pathname &signature)
  {
    return _pimpl->_backend->verify( file, signature );
  }

  bool KeyManagerCtx::exportKey(const std::string &id, std::ostream &stream)
  {
    ByteArray keydata;
    if ( ! exportKey( id, keydata ) )
      return false;

    stream.write( keydata.data(), keydata.size() );
    return bool( stream );
  }

  bool KeyManagerCtx::exportKey(const std::string &id, ByteArray &keydata)
  {
    return _pimpl->_backend->exportKey( id, keydata );
  }

  bool KeyManagerCtx::exportKeyByFpr(const std::string &fpr, std::ostream &stream)
  {
    ByteArray keydata;
    if ( ! exportKeyByFpr( fpr, keydata ) )
      return false;

    stream.write( keydata.data(), keydata.size() );
    return bool( stream );
  }

  bool KeyManagerCtx::exportKeyByFpr(const std::string &fpr, ByteArray &keydata)
  {
    return _pimpl->_backend->exportKeyByFpr( fpr, keydata );
  }

  bool KeyManagerCtx::importKey(const Pathname &keyfile)
  {
    return _pimpl->_backend->importKey( keyfile );
  }

  bool KeyManagerCtx::importKey( std::istream & stream )
  {
    ByteArray keydata;

    constexpr size_t bufSize = 4096;
    char buf[bufSize];
    while ( stream.read( buf, sizeof(buf) ) || stream.gcount() ) {
      keydata.insert( keydata.end(), buf, buf + stream.gcount() );
    }

    if ( stream.bad() ) {
      ERR << "Error importing key: failed to read key stream" << endl;
      return false;
    }

    return importKey( keydata );
  }

  bool KeyManagerCtx::importKey( const ByteArray &keydata )
  {
    return _pimpl->_backend->importKey( keydata );
  }

  bool KeyManagerCtx::deleteKey(const std::string &id)
  {
    return _pimpl->_backend->deleteKey( id );
  }

  std::list<std::string> KeyManagerCtx::readSignatureFingerprints(const Pathname &signature)
  { return _pimpl->_backend->readSignatureFingerprints( signature ); }

  std::list<std::string> KeyManagerCtx::readSignatureFingerprints(const ByteArray &keyData)
  { return _pimpl->_backend->readSignatureFingerprints( keyData ); }

} // namespace zypp
///////////////////////////////////////////////////////////////////
