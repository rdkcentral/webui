Procedure to create test output files

1) checkout and create a desktop build of jst
    git clone ssh://gerrit.teamccp.com:29418/rdk/components/generic/jst/generic jst
    cd jst
    git checkout topic/tiny_rdk_top
    mkdir build
    cd build
    cmake -DBUILD_TESTING=ON ..
    make

2) checkout webui
    git clone ssh://gerrit.teamccp.com:29418/rdk/rdkb/components/opensource/ccsp/webui/generic webui
    cd webui
    git checkout topic/tiny_rdk_top


3) edit webui/source/Styles/xb3/jst_tests/create_parsed_files.sh
    set the top 2 paths to your local paths:
    JST_PATH=/data/xb3_1212/generic/jst
    WEBUI_PATH=/data/xb3_1212/generic/webui

4) run webui/source/Styles/xb3/jst_tests/create_parsed_files.sh

5) in webui/source/Styles/xb3/jst_tests verify the following files were updated:
    revision.txt (should contain the current commit hash of jst and webui repos)
    webui.tgz (you might untar and chech that every .jst file, has a corresponding .jst.parsed files)

6) add these 2 files and commit
    cd webui
    git add webui/source/Styles/xb3/jst_tests/revision.txt webui/source/Styles/xb3/jst_tests/webui.tgz
    git commit 
    git review topic/tiny_rdk_top(or the current branch)
  
  
Procedure to test jst against webui

1) checkout and create a desktop build of jst
    git clone ssh://gerrit.teamccp.com:29418/rdk/components/generic/jst/generic jst
    cd jst
    git checkout topic/tiny_rdk_top
    mkdir build
    cd build
    cmake -DBUILD_TESTING=ON -DTEST_COMCAST_WEBUI=ON ..
    make
    make install

2) run tests/testGroup.webui
      cd tests/webui
      ../testGroup.webui


CI test details
===============

The ".github/workflows/jst-syntax.yml" workflow runs on pushes and pull
requests. It provides these checks:

PHP:

1. Use PHP 5.6 to lint every .php file under source/.
2. Run standalone helper tests in tests/php/ with PHPUnit 5.7.

JST:

1. Clone and build the javascript-templates dependency.
2. Parse every xb3 and xb6 .jst template with jst --parse-only.
3. Compile every template with jst -c.

Browser-side output:

1. Flatten template includes and server-side code.
2. Validate HTML tag structure.
3. Parse inline JavaScript with Node.js through Jest.


Local test details
=================

PHP syntax and unit tests (PHP 5.6 and PHPUnit 5.7):

    find source -type f -name '*.php' -print0 | sort -z | xargs -0 -n1 php -l
    phpunit --configuration phpunit.xml.dist

Browser-side HTML and JavaScript tests:

    npx --yes jest@29 --runInBand tests/jst/test_jst_frontend.test.js

JST parse and compile tests:

1. Build javascript-templates and copy its jst_prefix.js and jst_suffix.js
   files to /usr/video_analytics/.
2. Set JST_BIN to the built jst executable and JST_JSTS to its jsts directory.
3. Run:

    JST_BIN=/path/to/jst/build/jst JST_JSTS=/path/to/jst/jsts \
        python3 tests/jst/test_jst_syntax.py