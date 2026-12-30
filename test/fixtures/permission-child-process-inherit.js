'use strict';

if (!process.permission || !process.permission.has('child')) {
  process.stderr.write('Permission Model was not inherited\n');
  process.exitCode = 1;
} else {
  process.stdout.write('Permission Model inherited\n');
}
