<?php

require_once __DIR__ . '/../class/user_external_access.class.php';

class ForgottenPasswordController extends Controller
{
	/**
	 * Store var for template
	 * @var stdClass
	 */
	public $tpl;

	public function __construct() {
		$this->accessNeedLoggedUser = false;
		$this->tpl = new stdClass();
	}

	/**
	 * check current access to controller
	 *
	 * @param void
	 * @return  bool
	 */
	public function checkAccess() {
		global $conf;
		// No password to recover when the customer login is closed
		$this->accessRight = getDolGlobalString('EACCESS_ACTIVATE_FORGOT_PASSWORD_FEATURE') && !getDolGlobalInt('EACCESS_DISABLE_LOGIN');
		return parent::checkAccess();
	}

	/**
	 * action method is called before html output
	 * can be used to manage security and change context
	 *
	 * @param void
	 * @return void
	 */
	public function action(){
		global $langs, $conf,$dolibarr_main_authentication, $db, $user;
		$context = Context::getInstance();

		$context->doNotDisplayHeaderBar = 1;
		$context->doNotDisplayMenu = 0;

		// The feature can be disabled from the setup: no action at all in that case
		if (!$this->checkAccess()) {
			return;
		}


		// Load translation files required by page
		$langs->loadLangs(array('errors', 'users', 'companies', 'ldap', 'other'));


		$this->username = GETPOST('username', 'alphanohtml');
		$this->passwordhash = GETPOST('passwordhash', 'alpha');

		$parameters = array('username' => $this->username);

		$hookRes = $this->hookDoAction($parameters);


		// init tpl vars;
		$this->tpl->message = '';

		$this->tpl->mode = $dolibarr_main_authentication;
		if (!$this->tpl->mode) $this->tpl->mode = 'http';

		// Security graphical code
		$this->tpl->captcha;
		if (function_exists("imagecreatefrompng")){
			$this->tpl->captcha = 1;
		}


		if(empty($hookRes)){
			$context->title = $langs->trans('Welcome');
			$context->desc = $langs->trans('WelcomeDesc');

			/*  */


			// Validate new password
			if ($context->action == 'validatenewpassword' && $this->username && $this->passwordhash)
			{
				$edituser = new UserExternalAccess($db);
				$result = $edituser->fetch('', $this->username);

				// Only an active external user with a pending reset request can validate it: an empty pass_temp
				// would otherwise match the hash of an empty string and reset any account (internal ones included)
				$canValidate = ($result > 0 && !empty($edituser->pass_temp) && $edituser->socid > 0 && (int) $edituser->status === 1);

				if (!$canValidate)
				{
					$langs->load("errors");
					$this->tpl->message.= '<div class="text-danger">'.$langs->trans("ErrorFailedToValidatePasswordReset").'</div>';
				} else {
					if (dol_verifyHash($edituser->pass_temp, $this->passwordhash))
					{
						// Clear session
						unset($_SESSION['dol_login']);
						$_SESSION['dol_loginmesg'] = $langs->trans('NewPasswordValidated'); // Save message for the session page

						$newpassword = $edituser->setPassword($user, $edituser->pass_temp, 0);
						dol_syslog("passwordforgotten.php new password for user->id=".$edituser->id." validated in database");
						header("Location: ".$context->getControllerUrl());
						exit;
					} else {
						$langs->load("errors");
						$this->tpl->message.= '<div class="text-danger">'.$langs->trans("ErrorFailedToValidatePasswordReset").'</div>';
					}
				}
			}
			// Action modif mot de passe
			if ($context->action == 'buildnewpassword' && $this->username)
			{
				$sessionkey = 'dolexternal_antispam_value';
				$ok = (array_key_exists($sessionkey, $_SESSION) === true && (strtolower($_SESSION[$sessionkey]) == strtolower($_POST['code'])));

				// Verify code
				if (!$ok)
				{
					$this->tpl->message.= '<div class="text-danger">'.$langs->trans("ErrorBadValueForCode").'</div>';
				}
				else
				{
					$isanemail = preg_match('/@/', $this->username);

					$edituser = new UserExternalAccess($db);
					$result = $edituser->fetch('', $this->username, '', 1);
					if ($result == 0 && $isanemail)
					{
						$result = $edituser->fetch('', '', '', 1, -1, $this->username);
					}

					// The portal only manages external users: internal accounts are handled like unknown logins
					if ($result > 0 && (empty($edituser->socid) || (int) $edituser->status !== 1)) {
						$result = 0;
						$edituser->error = 'USERNOTFOUND';
					}

					$this->tpl->message.= '<div class="margin-top-if-not-empty">';
					if ($result <= 0)
					{
						$this->tpl->message.= '<div class="alert alert-info">';
						if (!$isanemail) {
							$this->tpl->message .= $langs->trans("IfLoginExistPasswordRequestSent");
						} else {
							$this->tpl->message .= $langs->trans("IfEmailExistPasswordRequestSent");
						}
						$this->tpl->message .= '</div>';
						$this->username = '';
					} else {
						if (!$edituser->email)
						{
							dol_syslog(__METHOD__.' password reset asked for login without email, id='.$edituser->id, LOG_WARNING);
							$this->tpl->message.= '<div class="alert alert-info">'.$langs->trans($isanemail ? "IfEmailExistPasswordRequestSent" : "IfLoginExistPasswordRequestSent").'</div>';
						}
						else
						{
							$newpassword = $edituser->setPassword($user, '', 1);
							if ($newpassword < 0)
							{
								// Failed
								$this->tpl->message.= '<div class="alert alert-danger">'.$langs->trans("ErrorFailedToChangePassword").'</div>';
							} else {
								// Success
								if ($edituser->send_password($user, $newpassword, 1) > 0)
								{
									$this->tpl->message.= '<div class="alert alert-info">';
									if (!$isanemail) {
										$this->tpl->message.= $langs->trans("IfLoginExistPasswordRequestSent");
									} else {
										$this->tpl->message.= $langs->trans("IfEmailExistPasswordRequestSent");
									}
									$this->tpl->message.= '</div>';
									$this->username = '';
								} else {
									dol_syslog(__METHOD__.' password reset mail failed: '.$edituser->error, LOG_ERR);
									$this->tpl->message.= '<div class="text-danger">'.$langs->trans("ErrorFailedToChangePassword").'</div>';
								}
							}
						}
					}
					$this->tpl->message.= '</div>';
				}
			}
		}
	}


	/**
	 *
	 * @param void
	 * @return void
	 */
	public function display(){
		global $conf, $langs;

		if (!$this->checkAccess()) {
			return $this->display404();
		}

		$this->loadTemplate('header');

		$hookRes = $this->hookPrintPageView();

		if(empty($hookRes)){

			?>
			<header class="masthead text-center  d-flex">
				<div class="container my-auto">
					<?php
					$this->loadTemplate('form.forgotten_password');
					?>
				</div>
			</header>
			<?php

		}

		$this->loadTemplate('footer');
	}
}
