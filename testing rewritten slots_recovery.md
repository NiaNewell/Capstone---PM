

						TEST TABLE	v1


|**Lost PIN/USB:**|Original rk: YES|F\_Pass rk:<br />YES |C\_PIN rk: YES|C\_PASS rk:<br />YES|
|-|-|-|-|-|
|**Forgot Pass:** |Original rk: YES|L\_PIN rk: YES|C\_PIN rk:<br />YES|C\_PASS rk: YES|




| Starting state         | Action                | Expected result    |

| ---------------------- | --------------------- | ------------------ |

| Setup                  | Normal login          | ✅                  |✅

| Setup                  | Recover lost password | ✅                  |✅

| Setup                  | Recover lost USB      | ✅                  |✅

| Setup                  | Change password       | New RK works       | ✅

| Setup                  | Change PIN            | New RK works       |	✅

| Changed password       | Normal login          | New password works |	✅

| Changed password       | Old password          | Fails              |	✅

| Changed password       | New RK recovery       | Works              |	✅

| Changed PIN            | New PIN login         | Works              |	✅

| Changed PIN            | Old PIN               | Fails              |	✅

| Changed PIN            | New RK recovery       | Works              |	

| Lost password recovery | New password login    | Works              |	✅

| Lost USB recovery      | New USB + PIN login   | Works              |	✅

| Any change             | Old RK                | Fails              |



Authentication tests

correct password + correct USB → succeeds

incorrect password + correct USB → fails

correct password + incorrect USB → fails

recovery key + USB → succeeds

recovery key alone → fails

password alone → fails







