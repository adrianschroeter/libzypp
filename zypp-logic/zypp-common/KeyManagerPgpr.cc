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
 *  \note Not implemented yet: all operations throw until the libpgpr
 *  backend is functional. Building with WITH_PGP_BACKEND=pgpr is for
 *  build testing only, do not ship it.
*/
#include "KeyRingException.h"

#include "private/pgp_backend_p.h"

///////////////////////////////////////////////////////////////////
namespace zypp
{ /////////////////////////////////////////////////////////////////

  namespace pgp
  { ///////////////////////////////////////////////////////////////

    namespace
    {
      class KeyManagerPgpr : public Backend
      {
      public:
        explicit KeyManagerPgpr( const Pathname & keyring_r )
        : _homedir( keyring_r )
        {}

        Pathname homedir() const override
        { return _homedir; }

        std::list<PublicKeyData> listKeys() override
        { notImplemented(); }

        bool verify( const Pathname & file_r, const Pathname & signature_r ) override
        { notImplemented(); }

        bool exportKey( const std::string & id_r, ByteArray & keydata_r ) override
        { notImplemented(); }

        bool exportKeyByFpr( const std::string & fpr_r, ByteArray & keydata_r ) override
        { notImplemented(); }

        bool importKey( const Pathname & keyfile_r ) override
        { notImplemented(); }

        bool importKey( const ByteArray & keydata_r ) override
        { notImplemented(); }

        bool deleteKey( const std::string & id_r ) override
        { notImplemented(); }

        std::list<std::string> readSignatureFingerprints( const Pathname & signature_r ) override
        { notImplemented(); }

        std::list<std::string> readSignatureFingerprints( const ByteArray & keydata_r ) override
        { notImplemented(); }

      private:
        [[noreturn]] static void notImplemented()
        {
          ZYPP_THROW( KeyRingException( "The libpgpr OpenPGP backend is not implemented yet." ) );
        }

        Pathname _homedir;
      };

    } // namespace

    BackendPtr createPgprBackend( const Pathname & keyring_r, bool /*openpgp_r*/ )
    {
      return std::make_shared<KeyManagerPgpr>( keyring_r );
    }

    ///////////////////////////////////////////////////////////////
  } // namespace pgp
  ///////////////////////////////////////////////////////////////////
} // namespace zypp
///////////////////////////////////////////////////////////////////
