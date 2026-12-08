/*
 * Dual OpenPGP backend parity test (WITH_PGP_BACKEND=both only).
 *
 * The backend is chosen once per process (ZYPP_PGP_BACKEND), so the test
 * runs itself twice in child processes, once per backend. Each child runs
 * the cases listed in data/PgpParity/cases through the KeyManagerCtx API
 * and dumps one "case<TAB>field<TAB>value" line per observation. The parent
 * compares both dumps: every difference fails, unless it matches an entry
 * of data/PgpParity/allow ("<case-regex> <field-regex> <reason>"). Entries
 * matching no difference fail too, so the list stays tight.
 */
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <list>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include <zypp-common/KeyManager.h>
#include <zypp-common/PublicKey.h>
#include <zypp-core/base/String.h>
#include <zypp-core/fs/TmpPath.h>

using namespace zypp;

#define DATADIR (Pathname(TESTS_SRC_DIR) + "/zypp/data")

namespace
{
  const char * const DUMP_ENV = "ZYPP_PARITY_DUMP";

  using Dump = std::map<std::string, std::string>;	// "case\tfield" -> value

  struct Dumper
  {
    std::ofstream & out;
    void operator()( const std::string & case_r, const std::string & field_r, const std::string & value_r )
    { out << case_r << '\t' << field_r << '\t' << value_r << '\n'; }
  };

  std::string seconds( const Date & date_r )
  { return str::numstring( static_cast<Date::ValueType>( date_r ) ); }

  std::string boolstr( bool val_r )
  { return val_r ? "true" : "false"; }

  /** Dump the fields of \a keys_r, sorted by fingerprint. */
  void dumpKeys( Dumper & dump, const std::string & case_r, const std::string & prefix_r, std::list<PublicKeyData> keys_r )
  {
    keys_r.sort( []( const PublicKeyData & a, const PublicKeyData & b ) { return a.fingerprint() < b.fingerprint(); } );
    dump( case_r, prefix_r + ".count", str::numstring( keys_r.size() ) );
    unsigned i = 0;
    for ( const auto & key : keys_r )
    {
      const std::string p { prefix_r + "[" + str::numstring( i++ ) + "]." };
      dump( case_r, p + "id",          key.id() );
      dump( case_r, p + "fingerprint", key.fingerprint() );
      dump( case_r, p + "name",        key.name() );
      dump( case_r, p + "algoName",    key.algoName() );
      dump( case_r, p + "created",     seconds( key.created() ) );
      dump( case_r, p + "expires",     seconds( key.expires() ) );
      std::vector<std::string> subs;
      for ( const auto & sub : key.subkeys() )
        subs.push_back( sub.id() + ":" + seconds( sub.created() ) + ":" + seconds( sub.expires() ) );
      std::sort( subs.begin(), subs.end() );
      dump( case_r, p + "subkeys", str::join( subs.begin(), subs.end(), "," ) );
      std::vector<std::string> sigs;	// in key order
      for ( const auto & sig : key.signatures() )
        sigs.push_back( sig.id() + ":" + seconds( sig.created() ) + ":" + seconds( sig.expires() ) + ":" + sig.name() );
      dump( case_r, p + "signatures", str::join( sigs.begin(), sigs.end(), "," ) );
    }
  }

  /** Run \a fnc_r, dump "EXCEPTION" as \a field_r if it throws. */
  template <class Fnc>
  void guarded( Dumper & dump, const std::string & case_r, const std::string & field_r, Fnc && fnc_r )
  {
    try { fnc_r(); }
    catch ( ... ) { dump( case_r, field_r, "EXCEPTION" ); }
  }

  void runKeyCase( Dumper & dump, const std::string & file_r )
  {
    const std::string c { "key:" + file_r };
    const Pathname file { DATADIR / file_r };

    guarded( dump, c, "read", [&]() {
      KeyManagerCtx ctx { KeyManagerCtx::createForOpenPGP() };
      dumpKeys( dump, c, "read", ctx.readKeyFromFile( file ) );
    });

    guarded( dump, c, "ring", [&]() {
      filesystem::TmpDir ring;
      KeyManagerCtx ctx { KeyManagerCtx::createForOpenPGP( ring.path() ) };
      bool imported = false;
      guarded( dump, c, "import", [&]() { imported = ctx.importKey( file ); } );
      dump( c, "import", boolstr( imported ) );
      std::list<PublicKeyData> keys { ctx.listKeys() };
      dumpKeys( dump, c, "ring", keys );

      // export round trip: what the exported data reads as
      keys.sort( []( const PublicKeyData & a, const PublicKeyData & b ) { return a.fingerprint() < b.fingerprint(); } );
      unsigned i = 0;
      for ( const auto & key : keys )
      {
        const std::string p { "export[" + str::numstring( i++ ) + "]" };
        ByteArray data;
        const bool ok = ctx.exportKeyByFpr( key.fingerprint(), data );
        dump( c, p + ".ok", boolstr( ok ) );
        if ( not ok )
          continue;
        filesystem::TmpFile tmp;
        {
          std::ofstream o( tmp.path().asString(), std::ios::binary );
          o.write( data.data(), data.size() );
        }
        KeyManagerCtx rctx { KeyManagerCtx::createForOpenPGP() };
        dumpKeys( dump, c, p, rctx.readKeyFromFile( tmp.path() ) );
      }
    });
  }

  void runVerifyCase( Dumper & dump, const std::string & label_r, const std::string & key_r,
                      const std::string & sig_r, const std::string & data_r )
  {
    const std::string c { "verify:" + label_r };
    filesystem::TmpDir ring;
    guarded( dump, c, "verify", [&]() {
      KeyManagerCtx ctx { KeyManagerCtx::createForOpenPGP( ring.path() ) };
      bool imported = false;
      guarded( dump, c, "import", [&]() { imported = ctx.importKey( DATADIR / key_r ); } );
      dump( c, "import", boolstr( imported ) );
      dump( c, "verify", boolstr( ctx.verify( DATADIR / data_r, DATADIR / sig_r ) ) );
    });
  }

  void runSigidCase( Dumper & dump, const std::string & sig_r )
  {
    const std::string c { "sigid:" + sig_r };
    guarded( dump, c, "fingerprints", [&]() {
      KeyManagerCtx ctx { KeyManagerCtx::createForOpenPGP() };
      const std::list<std::string> fprs { ctx.readSignatureFingerprints( DATADIR / sig_r ) };
      dump( c, "fingerprints", str::join( fprs.begin(), fprs.end(), "," ) );
    });
  }

  /** Lines of \a file_r without comments and blank lines, split at whitespace. */
  std::vector<std::vector<std::string>> readTable( const Pathname & file_r )
  {
    std::vector<std::vector<std::string>> ret;
    std::ifstream in( file_r.asString() );
    BOOST_REQUIRE_MESSAGE( in, "cannot read " << file_r );
    std::string line;
    while ( std::getline( in, line ) )
    {
      line = str::trim( line.substr( 0, line.find( '#' ) ) );
      if ( line.empty() )
        continue;
      std::vector<std::string> words;
      str::split( line, std::back_inserter( words ) );
      ret.push_back( std::move( words ) );
    }
    return ret;
  }

  Dump readDump( const Pathname & file_r )
  {
    Dump ret;
    std::ifstream in( file_r.asString() );
    BOOST_REQUIRE_MESSAGE( in, "cannot read dump " << file_r );
    std::string line;
    while ( std::getline( in, line ) )
    {
      const auto t = line.rfind( '\t' );
      BOOST_REQUIRE_MESSAGE( t != std::string::npos, "bad dump line: " << line );
      ret[line.substr( 0, t )] = line.substr( t + 1 );
    }
    return ret;
  }

  Pathname selfExe()
  {
    char buf[4096];
    const ssize_t n = ::readlink( "/proc/self/exe", buf, sizeof(buf) - 1 );
    BOOST_REQUIRE( n > 0 );
    buf[n] = '\0';
    return Pathname( buf );
  }

  Dump dumpWith( const std::string & backend_r, const Pathname & dir_r )
  {
    const Pathname out { dir_r / ( "dump-" + backend_r ) };
    const Pathname log { dir_r / ( "log-" + backend_r ) };
    const std::string cmd { str::Str() << "ZYPP_PGP_BACKEND=" << backend_r << " " << DUMP_ENV << "=" << out
                                       << " " << selfExe() << " --run_test=parity_dump --catch_system_errors=no"
                                       << " >" << log << " 2>&1" };
    const int rc = std::system( cmd.c_str() );
    BOOST_REQUIRE_MESSAGE( rc == 0, "dump with backend " << backend_r << " failed (" << rc << "), see " << log );
    return readDump( out );
  }
} // namespace

// Child mode: only does something when started by backend_parity.
BOOST_AUTO_TEST_CASE(parity_dump)
{
  const char * out = ::getenv( DUMP_ENV );
  if ( not out )
    return;

  std::ofstream o( out );
  BOOST_REQUIRE( o );
  Dumper dump { o };
  for ( const auto & row : readTable( DATADIR / "PgpParity/cases" ) )
  {
    if ( row[0] == "key" && row.size() == 2 )
      runKeyCase( dump, row[1] );
    else if ( row[0] == "verify" && row.size() == 5 )
      runVerifyCase( dump, row[1], row[2], row[3], row[4] );
    else if ( row[0] == "sigid" && row.size() == 2 )
      runSigidCase( dump, row[1] );
    else
      BOOST_ERROR( "bad case line: " << str::join( row.begin(), row.end(), " " ) );
  }
}

BOOST_AUTO_TEST_CASE(backend_parity)
{
  if ( ::getenv( DUMP_ENV ) )
    return;	// child mode

  filesystem::TmpDir tmp;
  const Dump gpgme { dumpWith( "gpgme", tmp.path() ) };
  const Dump pgpr  { dumpWith( "pgpr",  tmp.path() ) };
  BOOST_REQUIRE( not gpgme.empty() );

  // allow-list: "<case-regex> <field-regex> <reason...>", full matches
  struct Allow { std::string text; std::regex caseRx; std::regex fieldRx; bool used = false; };
  std::vector<Allow> allowed;
  for ( const auto & row : readTable( DATADIR / "PgpParity/allow" ) )
  {
    BOOST_REQUIRE_MESSAGE( row.size() >= 3, "allow entry needs case, field and reason: " << row[0] );
    allowed.push_back( { row[0] + " " + row[1], std::regex( row[0] ), std::regex( row[1] ) } );
  }

  std::set<std::string> keys;
  for ( const auto & e : gpgme ) keys.insert( e.first );
  for ( const auto & e : pgpr )  keys.insert( e.first );

  unsigned diffs = 0;
  for ( const auto & k : keys )
  {
    const auto g = gpgme.find( k );
    const auto p = pgpr.find( k );
    const std::string gv { g == gpgme.end() ? "<missing>" : g->second };
    const std::string pv { p == pgpr.end()  ? "<missing>" : p->second };
    if ( gv == pv )
      continue;
    const std::string c { k.substr( 0, k.find( '\t' ) ) };
    const std::string f { k.substr( k.find( '\t' ) + 1 ) };
    auto a = std::find_if( allowed.begin(), allowed.end(), [&]( const Allow & e ) {
      return std::regex_match( c, e.caseRx ) && std::regex_match( f, e.fieldRx );
    });
    if ( a != allowed.end() ) {
      a->used = true;
      BOOST_TEST_MESSAGE( "allowed difference " << k << ": gpgme=" << gv << " pgpr=" << pv );
      continue;
    }
    ++diffs;
    BOOST_ERROR( "backend difference " << k << ": gpgme=" << gv << " pgpr=" << pv );
  }
  for ( const auto & a : allowed )
    BOOST_CHECK_MESSAGE( a.used, "stale allow entry (matches no difference): " << a.text );

  BOOST_TEST_MESSAGE( keys.size() << " observations compared, " << diffs << " unexpected differences" );
}
